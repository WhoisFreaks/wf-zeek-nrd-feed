##! whoisfreaks-nrd-cluster.zeek
##!
##! Gets the whole feed to the workers of a Zeek cluster. Does nothing on a
##! standalone sensor.
##!
##! The Intel framework sends every indicator to the workers in a message of its
##! own. With ZeroMQ, the default since Zeek 8.1, a million domains overflow the
##! message queues, which then drop some of them. Domains also get lost while the
##! workers connect. Workers then miss part of the feed.
##!
##! For our own domains the manager therefore
##!   * sends batches instead of single domains, at a steady pace, and
##!   * asks the workers for their count afterwards, and sends the list again in
##!     batches if one of them doesn't have all of it.
##! Other intel feeds keep using the framework's own way.
##!
##! This uses internals of the Intel framework that are the same in Zeek 8.0 to
##! 9.0. Older versions keep the framework's own way for our domains as well.

@load base/frameworks/cluster
@load base/frameworks/intel
@load policy/frameworks/intel/removal
@load ./whoisfreaks-nrd

@if ( Cluster::is_enabled() && Version::at_least("8.0.0") )

module WhoisFreaks_NRD;

export {
    ## Domains per message, and the pause between two messages.
    const batch_size = 5000 &redef;
    const batch_interval = 50msec &redef;

    ## How long after the last batch the workers are asked for their count.
    const check_delay = 30sec &redef;

    ## How long after the first load of the file the first batch goes out. The
    ## workers need to be connected by then, or they miss it.
    const start_delay = 10sec &redef;

    ## How often the list is sent again before we give up.
    const max_resends = 3 &redef;
}

# The parts of the Intel framework that we need are not exported, so the rest
# lives in its module. All names start with nrd_ to stay out of its way.
module Intel;

type NRDBatch: record {
    remove: bool;
    indicator_type: Type;
    indicators: vector of string;
};

# Manager -> workers, and back.
global nrd_apply_batch: event(batch: NRDBatch) &is_used;
global nrd_count_request: event() &is_used;
global nrd_count_reply: event(node: string, held: count) &is_used;

@if ( Cluster::local_node_type() == Cluster::MANAGER )

global nrd_queue: table[count] of NRDBatch;
global nrd_queue_head = 0;      # next batch to send
global nrd_queue_tail = 0;      # next free place
global nrd_filling = NRDBatch($remove=F, $indicator_type=DOMAIN, $indicators=vector());
global nrd_sending = F;
global nrd_check_scheduled = F;
global nrd_resends = 0;
global nrd_first_load_done = F;

event nrd_ask_for_counts()
    {
    nrd_check_scheduled = F;
    # While batches are going out the counts can't match. The last one
    # schedules a new check.
    if ( ! nrd_sending )
        Cluster::publish(Cluster::worker_topic, nrd_count_request);
    }

function nrd_schedule_check()
    {
    if ( nrd_check_scheduled )
        return;

    nrd_check_scheduled = T;
    schedule WhoisFreaks_NRD::check_delay { nrd_ask_for_counts() };
    }

event nrd_send_next_batch()
    {
    if ( nrd_queue_head == nrd_queue_tail )
        {
        nrd_sending = F;
        nrd_schedule_check();
        return;
        }

    Cluster::publish(Cluster::worker_topic, nrd_apply_batch, nrd_queue[nrd_queue_head]);
    delete nrd_queue[nrd_queue_head];
    ++nrd_queue_head;
    schedule WhoisFreaks_NRD::batch_interval { nrd_send_next_batch() };
    }

function nrd_queue_batch(batch: NRDBatch)
    {
    nrd_queue[nrd_queue_tail] = batch;
    ++nrd_queue_tail;
    }

function nrd_flush()
    {
    if ( |nrd_filling$indicators| == 0 )
        return;

    nrd_queue_batch(nrd_filling);
    nrd_filling = NRDBatch($remove=F, $indicator_type=DOMAIN, $indicators=vector());
    }

function nrd_start_sending(delay: interval)
    {
    nrd_flush();
    if ( nrd_sending )
        return;

    nrd_sending = T;
    schedule delay { nrd_send_next_batch() };
    }

function nrd_enqueue(domain: string, remove_it: bool)
    {
    if ( nrd_filling$remove != remove_it )
        {
        nrd_flush();
        nrd_filling$remove = remove_it;
        }

    nrd_filling$indicators += domain;
    if ( |nrd_filling$indicators| >= WhoisFreaks_NRD::batch_size )
        nrd_flush();
    }

function nrd_is_ours(item: Item): bool
    {
    return item$meta$source == WhoisFreaks_NRD::nrd_source && item$indicator_type == DOMAIN;
    }

# Like Intel::remove(), but the workers get the domain from our batch. Runs
# before the removal script's own hook. A domain that another feed lists as well
# stays for that feed.
hook filter_item(item: Item) &priority=4
    {
    if ( ! item$meta$remove || ! nrd_is_ours(item) )
        return;

    local domain = to_lower(item$indicator);
    if ( [domain, DOMAIN] in data_store$string_data && remove_meta_data(item) )
        {
        delete data_store$string_data[domain, DOMAIN];
        delete min_data_store$string_data[domain, DOMAIN];
        hook indicator_removed(domain, DOMAIN);
        nrd_enqueue(domain, T);
        }
    break;
    }

# Like Intel::insert(), but the workers get the domain from our batch. Runs after
# every other hook, so that those can still filter our domains.
hook filter_item(item: Item) &priority=-100
    {
    if ( ! nrd_is_ours(item) )
        return;

    local domain = to_lower(item$indicator);
    local is_new = [domain, DOMAIN] !in min_data_store$string_data;
    _insert(item, F);
    if ( is_new )
        nrd_enqueue(domain, F);
    break;
    }

event Input::end_of_data(name: string, source: string)
    {
    if ( source != WhoisFreaks_NRD::nrd_intel_file )
        return;

    nrd_resends = 0;
    nrd_start_sending(nrd_first_load_done ? 0sec : WhoisFreaks_NRD::start_delay);
    nrd_first_load_done = T;
    }

event nrd_count_reply(node: string, held: count)
    {
    local want = |min_data_store$string_data|;
    if ( nrd_sending || held == want )
        return;

    if ( nrd_resends >= WhoisFreaks_NRD::max_resends )
        {
        Reporter::warning(fmt("WhoisFreaks NRD: %s holds %d of %d indicators", node, held, want));
        return;
        }

    ++nrd_resends;
    Reporter::info(fmt("WhoisFreaks NRD: %s holds %d of %d indicators, sending the list again",
                       node, held, want));

    if ( held > want )
        {
        # It missed removals. Only a full copy, which replaces its list, helps.
        Cluster::publish(Cluster::node_topic(node), new_min_data_store, min_data_store);
        nrd_schedule_check();
        return;
        }

    # All workers get it. What they already have does no harm, and replies of
    # other workers are ignored while batches are going out. The count includes
    # other feeds, so send their indicators as well.
    local parts: table[Type] of NRDBatch;
    for ( [indicator, indicator_type] in min_data_store$string_data )
        {
        if ( indicator_type !in parts )
            parts[indicator_type] = NRDBatch($remove=F, $indicator_type=indicator_type,
                                             $indicators=vector());

        parts[indicator_type]$indicators += indicator;
        if ( |parts[indicator_type]$indicators| >= WhoisFreaks_NRD::batch_size )
            {
            nrd_queue_batch(parts[indicator_type]);
            delete parts[indicator_type];
            }
        }
    for ( _, batch in parts )
        nrd_queue_batch(batch);
    nrd_start_sending(0sec);
    }

@endif

@if ( Cluster::local_node_type() == Cluster::WORKER )

event nrd_apply_batch(batch: NRDBatch)
    {
    for ( _, indicator in batch$indicators )
        {
        local item = Item($indicator=indicator, $indicator_type=batch$indicator_type,
                          $meta=MetaData($source=WhoisFreaks_NRD::nrd_source));
        if ( batch$remove )
            event remove_indicator(item);
        else
            _insert(item, F);
        }
    }

event nrd_count_request()
    {
    Cluster::publish(Cluster::manager_topic, nrd_count_reply, Cluster::node,
                     |min_data_store$string_data|);
    }

@endif

@endif
