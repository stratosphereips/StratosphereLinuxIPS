##! Extra SMB logging for the Slips smb_analyzer module: file reads, writes
##! and closes in smb_files.log, and only failed logins in smb_cmd.log.

@load base/protocols/smb
@load policy/protocols/smb/log-cmds

module SMB;

export {
    # Slips sets these to F when the matching slips.yaml option is off.
    const slips_log_file_operations = T &redef;
    const slips_log_authentication_failures = T &redef;

    redef record FileInfo += {
        # when this operation happened. Zeek's ts can be when the file was
        # first seen.
        slips_event_ts: time &log &optional;
        # the same for every line of one open file, even after renames
        slips_file_id: string &log &optional;
        slips_write_seen: bool &log &default=F;
        slips_read_seen: bool &log &default=F;
    };
}

redef logged_file_actions += { FILE_READ, FILE_WRITE, FILE_CLOSE };

hook log_policy_files(rec: SMB::FileInfo, id: Log::ID, filter: Log::Filter)
    {
    if ( ! rec?$action )
        return;
    if ( rec$action in set(FILE_READ, FILE_WRITE, FILE_CLOSE) && ! slips_log_file_operations )
        break;
    rec$slips_event_ts = network_time();
    if ( rec?$fid )
        rec$slips_file_id = fmt("%s:%d:%.6f", rec$uid, rec$fid, time_to_double(rec$ts));
    # Zeek calls this for every chunk of data. Log only the first read and the
    # first write of each open file.
    if ( rec$action == FILE_WRITE )
        {
        if ( rec$slips_write_seen )
            break;
        rec$slips_write_seen = T;
        }
    else if ( rec$action == FILE_READ )
        {
        if ( rec$slips_read_seen )
            break;
        rec$slips_read_seen = T;
        }
    }

# smb_cmd.log: keep only the login commands that failed
hook log_policy(rec: SMB::CmdInfo, id: Log::ID, filter: Log::Filter)
    {
    if ( ! slips_log_authentication_failures )
        break;
    if ( rec$command !in set("SESSION_SETUP", "SESSION_SETUP_ANDX") )
        break;
    if ( ! rec?$status || rec$status in set("SUCCESS", "MORE_PROCESSING_REQUIRED", "PENDING") )
        break;
    }
