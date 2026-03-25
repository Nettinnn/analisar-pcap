#!/bin/bash

# CORES
red="\e[31m"
green="\e[32m"
yellow="\e[33m"
blue="\e[34m"
reset="\e[0m"

# BANNER
echo -e "$red"
echo "    █████╗ ██╗  ██╗███╗   ██╗"
echo "   ██╔══██╗╚██╗██╔╝████╗  ██║"
echo "   ███████║ ╚███╔╝ ██╔██╗ ██║"
echo "   ██╔══██║ ██╔██╗ ██║╚██╗██║"
echo "   ██║  ██║██╔╝ ██╗██║ ╚████║"
echo "   ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝"
echo ""
echo "      AXN PCAP Scanner"
echo -e "$reset"

# VERIFICA ARGUMENTO
if [ "$1" == "" ]
then
    echo -e "${yellow}Modo de uso:${reset}"
    echo "./axn_pcap_scanner.sh arquivo.pcap"
    exit 1
fi

pcap=$1

echo -e "${blue}[+] Arquivo analisado:${reset} $pcap"
echo ""

#################################################
echo -e "${yellow}[+] Procurando portas abertas...${reset}"

resultados=$(tshark -r "$pcap" \
-Y "tcp.flags.syn==1 && tcp.flags.ack==1" \
-T fields -e ip.src -e tcp.srcport | sort -u)

echo "$resultados"
echo ""

#################################################
echo -e "${yellow}[+] Testando conexões nas portas...${reset}"
echo ""

while read linha
do

ip=$(echo $linha | awk '{print $1}')
porta=$(echo $linha | awk '{print $2}')

echo -e "${blue}[+] Testando:${reset} $ip:$porta"

# HTTP
if [[ "$porta" == "80" || "$porta" == "8080" || "$porta" == "8000" ]]
then
    curl -s --max-time 3 http://$ip:$porta | head
else

resposta=$(echo "test" | timeout 3 nc $ip $porta 2>/dev/null)

if [ ! -z "$resposta" ]
then
echo -e "${green}[RESPOSTA]${reset}"
echo "$resposta"
else
echo "[-] Sem resposta"
fi

fi

echo ""

done <<< "$resultados"

#################################################
echo -e "${yellow}[+] Procurando URLs no PCAP...${reset}"
echo ""

tshark -r "$pcap" -Y http.request \
-T fields -e http.host -e http.request.uri | sort -u

echo ""

#################################################
echo -e "${yellow}[+] Procurando credenciais...${reset}"
echo ""

strings "$pcap" | grep -iE "user|login|pass|password|token|key" | sort -u

echo ""

#################################################
echo -e "${yellow}[+] Procurando possíveis FLAGS...${reset}"
echo ""

strings "$pcap" | grep -iE "flag|ctf|root|admin" | sort -u

echo ""

echo -e "${green}[+] Análise finalizada.${reset}"
