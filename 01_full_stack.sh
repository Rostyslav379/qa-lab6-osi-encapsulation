#!/bin/bash
# ЛР6. Повний стек протоколів для одного сеансу HTTP: DHCP -> ARP -> DNS -> TCP -> HTTP.
line() { echo; echo "=============== $* ==============="; echo; }
srv()  { sudo systemctl stop w1 2>/dev/null; sleep 1; sudo systemd-run --unit=w1 --collect "$@" >/dev/null 2>&1; sleep 2; }
stop() { sudo systemctl stop w1 2>/dev/null; sleep 1; }

sudo pkill -x iperf 2>/dev/null; sudo pkill -x tshark 2>/dev/null
sudo rm -f /tmp/*.pcap /home/ubuntu/*.pcap 2>/dev/null; sleep 1
echo "вільно на /: $(df -h / | awk 'NR==2{print $4}')"

line "КРОК 1. Підготовка: локальний веб-сервер на PC1"
sudo mkdir -p /srv/www
sudo tee /srv/www/index.html >/dev/null <<'HTML'
<!DOCTYPE html>
<html><head><title>QA Lab 6</title></head>
<body><h1>OSI encapsulation test page</h1>
<p>Lab 6, PC1 web server.</p></body></html>
HTML
srv python3 -m http.server 8080 --directory /srv/www --bind 10.0.0.1
ss -ltn 2>/dev/null | grep 8080 | head -1
echo "сервер на 10.0.0.1:8080 піднято"

line "КРОК 2. Скидання стану, щоб спостерігати повний цикл"
sudo ip netns exec pc2 ip neigh flush all
sudo ip neigh flush dev br0
sudo rm -f /var/lib/dhcp/dhclient*.leases
echo "ARP-кеш і оренда DHCP очищені"

line "КРОК 3. Захоплення всього трафіку клієнта"
sudo nohup tshark -i br0 -w /tmp/stack.pcap -a duration:40 >/dev/null 2>&1 &
sleep 3
echo "tshark запущено на br0 без фільтра"

echo
echo ">>> 3.1 отримання адреси по DHCP"
sudo ip netns exec pc2 timeout 20 dhclient -v veth-a1 2>&1 | grep -E "DHCPDISCOVER|DHCPOFFER|DHCPREQUEST|DHCPACK|bound" | head -5
sleep 1
echo
echo ">>> 3.2 перевірка шлюзу"
sudo ip netns exec pc2 route -n | tail -2
echo
echo ">>> 3.3 HTTP-запит до локального сервера PC1"
sudo ip netns exec pc2 timeout 15 curl -s -D - -o /dev/null http://10.0.0.1:8080/ 2>&1 | head -6
echo
echo ">>> 3.4 HTTP-запит назовні (через NAT, з резолвінгом імені)"
sudo ip netns exec pc2 timeout 20 curl -s -D - -o /dev/null http://neverssl.com/ 2>&1 | head -4
sleep 2
echo
echo ">>> 3.5 той самий ресурс, але через HTTPS"
sudo ip netns exec pc2 timeout 20 curl -s -o /dev/null -w "  код відповіді: %{http_code}, обсяг: %{size_download} Б\n" https://example.com/ 2>&1

sleep 12
sudo cp /tmp/stack.pcap /home/ubuntu/stack.pcap; sudo chown ubuntu:ubuntu /home/ubuntu/stack.pcap
echo
echo "кадрів захоплено: $(tshark -r /home/ubuntu/stack.pcap 2>/dev/null | wc -l), файл $(du -h /home/ubuntu/stack.pcap | cut -f1)"

line "КРОК 4. Які протоколи присутні у сеансі"
tshark -r /home/ubuntu/stack.pcap -q -z io,phs 2>/dev/null | head -30

line "КРОК 5. Хронологія сеансу за протоколами"
echo "--- DHCP ---"
tshark -r /home/ubuntu/stack.pcap -Y 'dhcp' 2>/dev/null | head -4
echo
echo "--- ARP ---"
tshark -r /home/ubuntu/stack.pcap -Y 'arp' 2>/dev/null | head -4
echo
echo "--- DNS ---"
tshark -r /home/ubuntu/stack.pcap -Y 'dns' 2>/dev/null | head -4
echo
echo "--- встановлення TCP-з'єднання до локального сервера ---"
tshark -r /home/ubuntu/stack.pcap -Y 'tcp.port==8080 && tcp.flags.syn==1' 2>/dev/null | head -3
echo
echo "--- HTTP ---"
tshark -r /home/ubuntu/stack.pcap -Y 'http' 2>/dev/null | head -6
stop
