## AirPlay devices ask each other for info with "GET /info?txtAirPlay&txtRAOP"
## over RTSP. This marks those connections as "airplay-info" in conn.log, so
## they can be whitelisted in Slips with a uri rule, without listing the IP
## of every device.
@load-sigs ./airplay-info.sig

event slips_airplay_info(state: signature_state, data: string)
    {
    add state$conn$service["airplay-info"];
    }
