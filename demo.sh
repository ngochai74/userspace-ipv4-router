#!/bin/bash

# Tắt phản hồi ping mặc định của Linux Kernel để tránh trùng lặp (DUP!)
sysctl -w net.ipv4.icmp_echo_ignore_all=1 > /dev/null 2>&1

# Tắt TX Checksum Offload trên veth để traceroute UDP hoạt động đủ các chặng
H1_IF=$(ip netns exec host1 ip -o link show | awk -F': ' '$2 != "lo" {print $2}' | cut -d'@' -f1)
H2_IF=$(ip netns exec host2 ip -o link show | awk -F': ' '$2 != "lo" {print $2}' | cut -d'@' -f1)
ip netns exec host1 ethtool -K "$H1_IF" tx off > /dev/null 2>&1
ip netns exec host2 ethtool -K "$H2_IF" tx off > /dev/null 2>&1

echo -e "\n--- 1. Ping trực tiếp tới Router ---"
ip netns exec host1 ping -c 2 192.168.1.1
sleep 1.5

echo -e "\n--- 2. Ping xuyên subnet: Host 1 -> Host 2 ---"
ip netns exec host1 ping -c 3 192.168.2.20
sleep 1.5

echo -e "\n--- 3. Kiểm thử hết TTL (Time Exceeded) ---"
ip netns exec host1 ping -c 2 -t 1 192.168.2.20
sleep 1.5

echo -e "\n--- 4. Kiểm thử mạng không tồn tại (Destination Unreachable) ---"
ip netns exec host1 ping -c 2 10.0.0.5
sleep 1.5

echo -e "\n--- 5. Dò đường (Traceroute) ---"
ip netns exec host1 traceroute -n 192.168.2.20
