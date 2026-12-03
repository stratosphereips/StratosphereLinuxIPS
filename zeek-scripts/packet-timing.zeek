##! Logs the times and sizes of packets inside long-lived TCP connections to
##! packet_timing.log, so slips can find packets sent at a regular pace.
##! Only loaded when beacon_detector.packet_timing.enabled is true in slips.yaml.
##! Packet contents are never logged.

@load base/protocols/conn

module SlipsPacketTiming;

export {
    redef enum Log::ID += { LOG };
    # slips overrides these values at startup, see
    # modules/beacon_detector/detection_settings_reader.py

    # packets needed in one direction before anything is logged
    const min_events: count = 12 &redef;
    # how many of the latest packets to remember per direction
    const window_events: count = 64 &redef;
    # log again after this many new packets
    const emit_every: count = 8 &redef;
    # stop following new connections once this many are being followed
    const max_connections: count = 2048 &redef;
    # ignore connections younger than this
    const min_age: interval = 30 secs &redef;
    # packets closer together than this are a burst, not a beacon
    const min_gap: interval = 1 sec &redef;
    # the remembered packets must cover at least this much time
    const min_span: interval = 60 secs &redef;
    # bigger packets are data transfers, not beacons
    const max_payload_bytes: count = 512 &redef;
    # also follow empty ACKs and TCP keepalives
    const include_acks: bool = F &redef;

    type Info: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        # T when the packets were sent by the side that opened the connection
        is_orig: bool &log;
        # "data", "ack" or "keepalive"
        kind: string &log;
        history: string &log;
        service: set[string] &log;
        times: vector of time &log;
        lengths: vector of count &log;
        # packets of this kind seen so far in this direction
        event_count: count &log;
        orig_bytes: count &log;
        resp_bytes: count &log;
    };
}

# The latest packets of one kind in one direction of a connection.
# times and lengths are filled in a circle: once window_events packets are
# stored, the next packet overwrites the oldest one.
type RecentPackets: record {
    times: vector of time &default=vector();
    lengths: vector of count &default=vector();
    packets_seen: count &default=0;
    packets_seen_at_last_log: count &default=0;
};

type FollowedConnection: record {
    # highest sequence number seen from each side, used to spot
    # retransmissions and keepalives. indexed by is_orig
    highest_seq_seen: table[bool] of count &default=table();
    # indexed by is_orig and packet kind
    recent_packets: table[bool, string] of RecentPackets &default=table();
};

# indexed by connection uid
global followed_connections: table[string] of FollowedConnection &read_expire=1 hr;
global is_capacity_warning_printed = F;

function forget_packets(recent: RecentPackets)
    {
    recent$times = vector();
    recent$lengths = vector();
    recent$packets_seen = 0;
    recent$packets_seen_at_last_log = 0;
    }

# Writes the remembered packets to packet_timing.log, oldest first.
# Does nothing if there are too few packets, they cover too little time, or
# nothing new arrived since the last log line.
function log_recent_packets(c: connection, is_orig: bool, kind: string, recent: RecentPackets)
    {
    if ( |recent$times| < min_events || recent$packets_seen == recent$packets_seen_at_last_log )
        return;
    # when the circle is full, the oldest packet sits right after the newest
    local oldest_index = recent$packets_seen >= window_events ? recent$packets_seen % window_events : 0;
    local newest_index = (recent$packets_seen - 1) % window_events;
    if ( recent$times[newest_index] - recent$times[oldest_index] < min_span )
        return;
    local times_oldest_first: vector of time;
    local lengths_oldest_first: vector of count;
    for ( i in recent$times )
        {
        local index = (oldest_index + i) % window_events;
        times_oldest_first[i] = recent$times[index];
        lengths_oldest_first[i] = recent$lengths[index];
        }
    Log::write(LOG, [$ts=times_oldest_first[|times_oldest_first|-1], $uid=c$uid, $id=c$id,
        $is_orig=is_orig, $kind=kind, $history=c$history, $service=c$service,
        $times=times_oldest_first, $lengths=lengths_oldest_first,
        $event_count=recent$packets_seen,
        $orig_bytes=c$orig$size, $resp_bytes=c$resp$size]);
    recent$packets_seen_at_last_log = recent$packets_seen;
    }

event zeek_init()
    {
    Log::create_stream(LOG, [$columns=Info, $path="packet_timing"]);
    }

event tcp_packet(c: connection, is_orig: bool, flags: string, seq: count,
                 ack: count, len: count, payload: string)
    {
    # skip young connections and the packets that open or close a connection
    if ( network_time() - c$start_time < min_age || /[SFR]/ in flags )
        return;
    # empty packets are only interesting when the user asked for ACKs
    if ( len == 0 && (! include_acks || /A/ !in flags) )
        return;
    if ( c$uid !in followed_connections )
        {
        if ( len > max_payload_bytes )
            return;
        if ( |followed_connections| >= max_connections )
            {
            if ( ! is_capacity_warning_printed )
                {
                Reporter::warning("Packet timing collector reached max_connections; additional connections are not tracked.");
                is_capacity_warning_printed = T;
                }
            return;
            }
        followed_connections[c$uid] = FollowedConnection();
        }
    local followed = followed_connections[c$uid];
    local kind = len == 0 ? "ack" : "data";
    if ( len > 0 )
        {
        if ( is_orig in followed$highest_seq_seen && seq + len <= followed$highest_seq_seen[is_orig] )
            {
            # these bytes were already sent. a 1 byte resend is a TCP
            # keepalive, anything bigger is a retransmission and is skipped
            if ( len > 1 || ! include_acks )
                return;
            kind = "keepalive";
            }
        else
            followed$highest_seq_seen[is_orig] = seq + len;
        }
    if ( [is_orig, kind] !in followed$recent_packets )
        followed$recent_packets[is_orig, kind] = RecentPackets();
    local recent = followed$recent_packets[is_orig, kind];
    local now = network_time();
    local is_too_big = len > max_payload_bytes;
    local is_too_soon = |recent$times| > 0 && now - recent$times[(recent$packets_seen - 1) % window_events] < min_gap;
    if ( is_too_big || is_too_soon )
        {
        # a big packet or a burst breaks the regular pace, so start over
        forget_packets(recent);
        if ( is_too_big )
            return;
        }
    recent$times[recent$packets_seen % window_events] = now;
    recent$lengths[recent$packets_seen % window_events] = len;
    ++recent$packets_seen;
    local is_first_log = recent$packets_seen_at_last_log == 0;
    if ( |recent$times| >= min_events && (is_first_log || recent$packets_seen - recent$packets_seen_at_last_log >= emit_every) )
        log_recent_packets(c, is_orig, kind, recent);
    }

event connection_state_remove(c: connection)
    {
    if ( c$uid !in followed_connections )
        return;
    # the connection is over, log whatever wasn't logged yet
    for ( [is_orig, kind] in followed_connections[c$uid]$recent_packets )
        log_recent_packets(c, is_orig, kind, followed_connections[c$uid]$recent_packets[is_orig, kind]);
    delete followed_connections[c$uid];
    }
