##! whoisfreaks-nrd.zeek
##!
##! Loads the WhoisFreaks NRD indicator file into Zeek's Intelligence Framework
##! and raises a notice whenever live traffic touches a newly registered domain.
##!
##! The heavy lifting is all stock Zeek:
##!   * @load frameworks/intel/seen  feeds observed domains (DNS queries, HTTP
##!     Host headers, TLS SNI, X.509 cert CN/SAN, etc.) into the framework.
##!   * Intel::read_files ingests our tab-separated indicator file and hot-reloads
##!     it whenever fetch_nrd_feed.py rewrites it.
##!   * @load policy/frameworks/intel/removal  drops the domains that left the
##!     window, which the fetcher marks with meta.remove=T.
##!   * The Intel::match handler below turns every NRD hit into a
##!     WhoisFreaks_NRD::Domain_Hit notice, carrying the first-seen date that the
##!     fetcher wrote into meta.desc.
##!
##! Install: copy this directory to <prefix>/share/zeek/site/whoisfreaks-nrd/
##! then add to local.zeek:
##!   @load whoisfreaks-nrd

@load base/frameworks/intel
@load base/frameworks/notice
@load frameworks/intel/seen
@load policy/frameworks/intel/removal

module WhoisFreaks_NRD;

export {
    redef enum Notice::Type += {
        ## Live traffic referenced a domain present in the WhoisFreaks NRD feed.
        Domain_Hit,
    };

    ## Absolute path to the indicator file written by fetch_nrd_feed.py.
    ## Override in local.zeek if you changed NRD_OUTPUT_FILE.
    const nrd_intel_file = "/opt/zeek/share/zeek/site/intel/whoisfreaks-nrd.intel" &redef;

    ## Must match config.INTEL_SOURCE (the meta.source written into every row).
    ## Used to scope notices to this feed and stay quiet about other intel feeds.
    const nrd_source = "WhoisFreaks-NRD" &redef;
}

# Register the indicator file with the Intel framework. Zeek watches this file
# and reloads it automatically when the fetcher rewrites it (via the input
# framework), so on a standalone sensor a daily cron that just rewrites the
# file is enough -- no restart required.
redef Intel::read_files += { WhoisFreaks_NRD::nrd_intel_file };

# T once Zeek has read the whole indicator file for the first time.
global initial_load_done = F;

event Input::end_of_data(name: string, source: string)
    {
    if ( source == nrd_intel_file )
        initial_load_done = T;
    }

# After a restart Zeek holds none of the domains marked for removal, and would
# log "Tried to remove non-existing item" for each one. Skip them on that first
# read. Runs before the removal script's own hook, and only for our source.
hook Intel::filter_item(item: Intel::Item) &priority=5
    {
    if ( ! initial_load_done && item$meta$remove && item$meta$source == nrd_source )
        break;
    }

# Every domain of a day carries the same source and first-seen date. Let them
# share one record instead of keeping a copy per domain, which saves memory.
global shared_meta: table[string] of Intel::MetaData;

hook Intel::filter_item(item: Intel::Item) &priority=-50
    {
    if ( item$meta$remove || item$meta$source != nrd_source || ! item$meta?$desc )
        return;

    if ( item$meta$desc !in shared_meta )
        shared_meta[item$meta$desc] = item$meta;

    item$meta = shared_meta[item$meta$desc];
    }

event Intel::match(s: Intel::Seen, items: set[Intel::Item])
    {
    for ( item in items )
        {
        # Only act on indicators that came from our feed.
        if ( item$meta$source != WhoisFreaks_NRD::nrd_source )
            next;

        local desc = item$meta?$desc ? item$meta$desc : "newly registered domain";
        local where = fmt("%s", s$where);
        local msg = fmt("Traffic to WhoisFreaks NRD %s (%s), observed in %s",
                        s$indicator, desc, where);
        local uid = cat(s$indicator, where);

        # Attach the connection record when the match came from one (DNS, HTTP,
        # TLS...), otherwise raise a connectionless notice (e.g. cert-file match).
        if ( s?$conn )
            NOTICE([$note=WhoisFreaks_NRD::Domain_Hit,
                    $msg=msg, $sub=s$indicator, $identifier=uid,
                    $conn=s$conn]);
        else
            NOTICE([$note=WhoisFreaks_NRD::Domain_Hit,
                    $msg=msg, $sub=s$indicator, $identifier=uid]);

        break;  # one notice per Seen event is plenty
        }
    }