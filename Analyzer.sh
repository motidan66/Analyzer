#!/bin/bash
RA="./reports/report_analyzer.txt"
ts=$(date "+%H:%M")
ts2=$(date "+%I:%M %p")

#The script will first check if the user is root "admin privaledge"
if [[ $(id -u) -ne 0 ]];
    then    
        echo "This script must run as ROOT account, please run it with sudo."
        exit 1
    else
        echo "Welcome to the analyzer tool!"
fi

#The script will create a report folder + timestamp of the start of the script
mkdir ./reports > /dev/null 2>&1
echo "This is a report file for the analyzer tool.
The tool has started to analyze at $ts2" > ./reports/report_analyzer.txt

#The script will verify that all tools needed are installed, if not the script will install by itself
#Note: the user will need to download Volatility by himself
function tools_check(){
	command -v bulk_extractor &> /dev/null
	if [[ $? = "0" ]];
		then
			echo "bulk_extractor is installed" >> ./reports/report_analyzer.txt
		else
			echo "bulk_extractor is not installed, Now installing bulk_extractor..." >> ./reports/report_analyzer.txt
			(apt update ; apt install bulk_extractor -y) &> /dev/null
	fi
    command -v figlet &> /dev/null
		if [[ $? = "0" ]];
			then
				echo "figlet is installed" >> ./reports/report_analyzer.txt
			else
				echo "figlet is not installed, Now installing figlet..." >> ./reports/report_analyzer.txt
				(apt update ; apt install figlet -y) &> /dev/null
		fi
    command -v geoiplookup &> /dev/null
		if [[ $? = "0" ]];
			then
				echo "geoiplookup is installed" >> ./reports/report_analyzer.txt
			else
				echo "geoiplookup is not installed, Now installing geoiplookup..." >> ./reports/report_analyzer.txt
				(apt update ; apt install geoiplookup -y) &> /dev/null
		fi
}

function welcome(){
figlet "Welcome!"
echo "--------------------------------------------------"
}

#The user will provide a dump file to be analyzed and will check if the file exists
function get_dump(){

    read -p "[#] Please enter the file you would like to analyze: " DUMP
    if [[ -z $DUMP ]];
        then
            echo "You didn't input any filename or path to be analyzed, the script will exit now."
            exit 1
        else > /dev/null 2>&1
            if [[ -f $DUMP ]];
                then
                    echo "Your file to be analyzed will be: $DUMP"
                    read -p "[#] Please confirm the file name to be analyzed [Y/n]:" UA
                    if [[ "${UA,,}" == "y" ]];
                        then
                            echo "The tool will start now, please wait..."
                        else
                            echo "You didn't approve the file, please start again"
                            get_dump
                    fi
                else
                    echo "Your input is not a file, the script will exit now."
                    exit 1
            fi
    fi
}

#The script will extract the files from the mem file
function b_analyze(){
    bulk_extractor -o extracted_files.$ts $DUMP > ./reports/bulk_audit.$ts.txt 2>&1
    sleep 3
    grep -i "total mb\|total email\|Elapsed time" ./reports/bulk_audit.$ts.txt >> $RA
    echo "The target file was: $DUMP" >> $RA
    strings -a -n 8 $DUMP > ./reports/extracted_strings.txt
    echo "--------------------------------------------------"
    echo "The tool has successfully extracted the files from your file!"

    if [[ -f ./extracted_files.$ts/packets.pcap ]];
        then
            echo "The tool has found network traffic which is stored in a pcap file"
            packets_size=$(ls -lh "extracted_files.$ts" | grep packets | awk '{print $5}')
            echo "The file location is at: ./extracted_files.$ts/packets.pcap"
            echo -e "The file size is: $packets_size"
            echo "A $packets_size pcap file was found during the analysis" >> $RA
        else
            echo "No network file was found"
            echo "A pcap file was not found during the analysis" >> $RA
    fi
    cat ./reports/extracted_strings.txt | grep -iE "http://|https://" | sort -u | grep -E '^.{0,100}$' > ./reports/strings_url.txt
    cat ./reports/extracted_strings.txt | grep -i ".exe" | sort -u | grep -E '^.{0,20}$' > ./reports/strings_exe.txt
    cat ./reports/extracted_strings.txt | grep -i "username=" | uniq | grep -E '^.{0,25}$' > ./reports/strings_usernames.txt
    cat ./reports/extracted_strings.txt | grep -i "password=" | uniq | grep -E '^.{0,25}$' > ./reports/strings_passwords.txt
    cat ./reports/extracted_strings.txt | grep -iEo "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}" | sort -u > ./reports/strings_email.txt
    cat ./reports/extracted_strings.txt | grep -E -o "\b[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\b" | sort -u > ./reports/strings_ip.txt

#The script will also find the countries from the ip's found 
    for g in $(cat ./reports/strings_ip.txt);
        do 
            echo -n "$g: "; geoiplookup "$g" | awk -F', ' '{print $2}';
    done > ./reports/strings_ip_countries.txt
    echo "The tool has found credentials,emails,urls,exe's,IP's + countries. Results are located at ./reports"
    echo "--------------------------------------------------"
}

#The script will ask the user to approve the mem file for further analysis
function vol_tool(){
echo "Welcome to the memory analysis tool! (Volatility)"

echo "Your mem file for analysis is: $DUMP"

read -p "[#] Please approve the file for analysis [y/n]:" ua

if [[ $ua = "y" ]];
	then
		echo "The tool will start now, please wait..."
	else
		echo "exit now"
		exit 1
fi
}

#The script will get the mem file profile using vol
function get_imageinfo(){
    imgprofile=$(./vol -f $DUMP imageinfo 2>/dev/null | grep Suggested | awk '{print $4}' | sed 's/,//g')
    if [[ -z "$imgprofile" ]];
        then
            echo "[-] This file cannot be analyzed in Volatility, Exiting..."
            exit 1
    else
        echo "--------------------------------------------------"
        echo "Your image profile is: $imgprofile"
    fi
}

#The script will run plugins more in depth information and will report to html files
function plugins(){
echo "The tool is identifying processes, net connections and registry information..."
plug_list="pslist connscan hivelist"
for x in $plug_list
do
./vol -f $DUMP --profile=$imgprofile $x --output=html --output-file=./reports/report_$x.html &> /dev/null
done
echo "The tool has successfully finished! All reports are saved at: ./reports"
}

#The script will zip all the results into a zip file
function zip_results(){
    echo "--------------------------------------------------"
    echo "Please wait for the tool to finalize and zip the full results..."
    zip -r results.zip reports/ extracted_files.$ts &> /dev/null
    echo "DONE :)"
}

welcome
tools_check
get_dump
b_analyze
vol_tool
get_imageinfo
plugins
zip_results