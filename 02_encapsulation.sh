#!/bin/bash
# ЛР6. Побайтовий розбір інкапсуляції + сеанс з автентифікацією.
line() { echo; echo "=============== $* ==============="; echo; }
srv()  { sudo systemctl stop w1 2>/dev/null; sleep 1; sudo systemd-run --unit=w1 --collect "$@" >/dev/null 2>&1; sleep 2; }
stop() { sudo systemctl stop w1 2>/dev/null; sleep 1; }
P=/home/ubuntu/stack.pcap

line "КРОК 1. Інкапсуляція одного HTTP-запиту: розмір заголовків за рівнями"
FR=$(tshark -r $P -Y 'http.request' -T fields -e frame.number 2>/dev/null | head -1)
echo "аналізується кадр №$FR (HTTP GET)"
echo
tshark -r $P -Y "frame.number==$FR" -T fields \
  -e frame.len -e eth.hdr_len -e ip.hdr_len -e tcp.hdr_len -e http.content_length 2>/dev/null | \
awk '{
  fl=$1; ih=$3; th=$4; eh=14;
  pay=fl-eh-ih-th;
  printf "  %-34s %6s Б\n","загальна довжина кадру:",fl
  printf "  %-34s %6s Б   рівень 2, канальний\n","заголовок Ethernet II:",eh
  printf "  %-34s %6s Б   рівень 3, мережевий\n","заголовок IPv4:",ih
  printf "  %-34s %6s Б   рівень 4, транспортний\n","заголовок TCP:",th
  printf "  %-34s %6s Б   рівень 7, прикладний\n","корисне навантаження HTTP:",pay
  printf "\n  службові дані: %d Б з %d (%.1f%%)\n", eh+ih+th, fl, 100*(eh+ih+th)/fl
}'

line "КРОК 2. Повне дерево інкапсуляції цього кадру"
tshark -r $P -Y "frame.number==$FR" -V 2>/dev/null | \
  grep -E "^(Frame |Ethernet II|Internet Protocol|Transmission Control|Hypertext Transfer)" | \
  sed 's/^/  /'

line "КРОК 3. Зміст прикладного рівня"
tshark -r $P -Y "frame.number==$FR" -T fields -e http.request.line 2>/dev/null | tr ',' '\n' | head -8 | sed 's/^/  /'

line "КРОК 4. Відповідність рівнів OSI і того, що реально видно у захопленні"
printf "  %-4s %-22s %-14s %s\n" "№" "Рівень OSI" "PDU" "Що спостерігається"
printf "  %-4s %-22s %-14s %s\n" "7" "Прикладний" "Дані" "HTTP: GET / HTTP/1.1, HTTP/1.0 200 OK"
printf "  %-4s %-22s %-14s %s\n" "6" "Представницький" "Дані" "окремого протоколу немає"
printf "  %-4s %-22s %-14s %s\n" "5" "Сеансовий" "Дані" "окремого протоколу немає"
printf "  %-4s %-22s %-14s %s\n" "4" "Транспортний" "Сегмент" "TCP, порти 52332 -> 8080"
printf "  %-4s %-22s %-14s %s\n" "3" "Мережевий" "Пакет" "IPv4, 10.0.0.10 -> 10.0.0.1"
printf "  %-4s %-22s %-14s %s\n" "2" "Канальний" "Кадр" "Ethernet II, MAC-адреси, EtherType 0x0800"
printf "  %-4s %-22s %-14s %s\n" "1" "Фізичний" "Біт" "поза межами захоплення"

line "КРОК 5. Сеанс з автентифікацією: що видно у відкритому HTTP"
srv python3 -m http.server 8080 --directory /srv/www --bind 10.0.0.1
sudo rm -f /tmp/auth.pcap
sudo nohup tshark -i br0 -f "tcp port 8080" -w /tmp/auth.pcap -a duration:14 >/dev/null 2>&1 &
sleep 3
echo "> клієнт надсилає облікові дані звичайним HTTP"
sudo ip netns exec pc2 timeout 10 curl -s -o /dev/null -u 'admin:SecretPass123' http://10.0.0.1:8080/ 2>&1
sudo ip netns exec pc2 timeout 10 curl -s -o /dev/null -X POST -d 'login=operator&password=Hunter2' http://10.0.0.1:8080/ 2>&1
sleep 9
sudo cp /tmp/auth.pcap /home/ubuntu/auth.pcap; sudo chown ubuntu:ubuntu /home/ubuntu/auth.pcap
echo
echo "--- заголовок Authorization у захопленні ---"
tshark -r /home/ubuntu/auth.pcap -Y 'http.authorization' -T fields -e http.authorization 2>/dev/null | head -2 | sed 's/^/  /'
echo
echo "--- Wireshark сам декодує облікові дані ---"
tshark -r /home/ubuntu/auth.pcap -V 2>/dev/null | grep -iE "Credentials|Authorization:" | head -4 | sed 's/^/  /'
echo
echo "--- тіло POST-запиту ---"
tshark -r /home/ubuntu/auth.pcap -Y 'urlencoded-form' -T fields -e urlencoded-form.key -e urlencoded-form.value 2>/dev/null | head -2 | sed 's/^/  /'
stop

line "КРОК 6. Те саме через HTTPS: що приховує шифрування"
echo "--- протоколи у TLS-сеансі ---"
tshark -r $P -Y 'tls' 2>/dev/null | head -5
echo
echo "--- чи видно прикладний рівень ---"
N=$(tshark -r $P -Y 'tls && http' 2>/dev/null | wc -l)
echo "  кадрів, де поверх TLS видно HTTP: $N"
echo
echo "--- що все одно лишається видимим ззовні ---"
tshark -r $P -Y 'tls.handshake.type==1' -T fields -e ip.dst -e tls.handshake.extensions_server_name 2>/dev/null | head -3 | sed 's/^/  адреса і SNI: /'
