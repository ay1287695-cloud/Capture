package com.hackingeverything.trafficcapture.net

data class SessionKey(
    val protocol: Int, // IpPacket.PROTOCOL_TCP or PROTOCOL_UDP
    val sourceIp: String,
    val sourcePort: Int,
    val destinationIp: String,
    val destinationPort: Int
)
