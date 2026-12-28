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
##!   * asks the workers for their count afterwards, and sends the full list
##!     again to a worker that doesn't have all of it.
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

    ## How often a worker gets the full list again before we give up.
    const max_resends = 3 &redef;
}

# The parts of the Intel framework that we need are not exported, so the rest
# lives in its module. All names start with nrd_ to stay out of its way.
module Intel;

type NRDBatch: record {
    remove: bool;
    domains: vector of string;
};

# Manager -> workers, and back.
global nrd_apply_batch: event(batch: NRDBatch) &is_used;
global nrd_count_request: event() &is_used;
global nrd_count_reply: event(node: string, held: count) &is_used;

@if ( Cluster::local_node_type() == Cluster::MANAGER )

global nrd_queue: table[count] of NRDBatch;
global nrd_queue_head = 0;      # next batch to send
global nrd_queue_tail = 0;      # next free place
global nrd_filling = NRDBatch($remove=F, $domains=vector());
global nrd_sending = F;
global nrd_check_scheduled = F;
global nrd_resends: table[string] of count &default=0;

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

function nrd_flush()
    {
    if ( |nrd_filling$domains| == 0 )
        return;

    nrd_queue[nrd_queue_tail] = nrd_filling;
    ++nrd_queue_tail;
    nrd_filling = NRDBatch($remove=F, $domains=vector());

    if ( ! nrd_sending )
        {
        nrd_sending = T;
        event nrd_send_next_batch();
        }
    }

function nrd_enqueue(domain: string, remove_it: bool)
    {
    if ( nrd_filling$remove != remove_it )
        {
        nrd_flush();
        nrd_filling$remove = remove_it;
        }

    nrd_filling$domains += domain;
    if ( |nrd_filling$domains| >= WhoisFreaks_NRD::batch_size )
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

    nrd_flush();
    clear_table(nrd_resends);
    }

event nrd_count_reply(node: string, held: count)
    {
    local want = |min_data_store$string_data|;
    if ( nrd_sending || held == want )
        return;

    if ( nrd_resends[node] >= WhoisFreaks_NRD::max_resends )
        {
        Reporter::warning(fmt("WhoisFreaks NRD: %s holds %d of %d domains", node, held, want));
        return;
        }

    nrd_resends[node] = nrd_resends[node] + 1;
    Reporter::info(fmt("WhoisFreaks NRD: %s holds %d of %d domains, sending the full list again",
                       node, held, want));
    Cluster::publish(Cluster::node_topic(node), new_min_data_store, min_data_store);
    nrd_schedule_check();
    }

@endif

@if ( Cluster::local_node_type() == Cluster::WORKER )

event nrd_apply_batch(batch: NRDBatch)
    {
    for ( _, domain in batch$domains )
        {
        local item = Item($indicator=domain, $indicator_type=DOMAIN,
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
