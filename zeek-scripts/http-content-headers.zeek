##! Adds the content type and encoding headers to http.log, never the body.

@load base/protocols/http

module HTTP;

export {
    redef record Info += {
        slips_request_content_type: string &log &optional;
        slips_response_content_type: string &log &optional;
        slips_request_content_encoding: string &log &optional;
        slips_response_content_encoding: string &log &optional;
        slips_request_headers_complete: bool &log &default=F;
        slips_response_headers_complete: bool &log &default=F;
    };
}

# longer header values are cut to keep http.log small
const slips_max_header_value_length = 256;

event http_all_headers(c: connection, is_orig: bool, hlist: mime_header_list) &priority=-5
    {
    set_state(c, is_orig);
    if ( is_orig ? c$http$slips_request_headers_complete : c$http$slips_response_headers_complete )
        return;
    # skip 1xx replies like "100 Continue", we want the final reply's headers
    if ( ! is_orig && (! c$http?$status_code || c$http$status_code < 200) )
        return;

    local content_type = "";
    local content_encoding = "";
    for ( header_index in hlist )
        {
        local header_name = to_upper(hlist[header_index]$name);
        if ( header_name == "CONTENT-TYPE" )
            content_type = sub_bytes(hlist[header_index]$value, 0, slips_max_header_value_length);
        else if ( header_name == "CONTENT-ENCODING" )
            content_encoding = sub_bytes(hlist[header_index]$value, 0, slips_max_header_value_length);
        }

    if ( is_orig )
        {
        c$http$slips_request_content_type = content_type;
        c$http$slips_request_content_encoding = content_encoding;
        c$http$slips_request_headers_complete = T;
        }
    else
        {
        c$http$slips_response_content_type = content_type;
        c$http$slips_response_content_encoding = content_encoding;
        c$http$slips_response_headers_complete = T;
        }
    }
