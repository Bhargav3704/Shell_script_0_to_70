#!/bin/bash
# ================================================================
# SOC ANALYST COMPLETE CHEAT SHEET
# Zoho Interview Preparation
# ================================================================

# SECTION 1 — AUTHENTICATION AND LOGIN ANALYSIS

# Find all successful SSH logins
grep "Accepted password" /var/log/auth.log

# Find all failed SSH logins
grep "Failed password" /var/log/auth.log

# Count failed logins per IP
grep "Failed password" /var/log/auth.log | awk '{print $11}' | sort | uniq -c | sort -rn

# Count failed logins per username
grep "Failed password" /var/log/auth.log | awk '{print $9}' | sort | uniq -c | sort -rn

# Find IPs with more than 10 failed attempts (brute force)
grep "Failed password" /var/log/auth.log | awk '{print $11}' | sort | uniq -c | awk '$1 > 10 {print "BRUTE FORCE:", $2, "attempts:", $1}'

# Find successful login after failed attempts from same IP
grep "Failed password" /var/log/auth.log | awk '{print $11}' | sort -u | while read ip; do
    fails=$(grep "Failed password.*$ip" /var/log/auth.log | wc -l)
    if [ "$fails" -gt 5 ]; then
        success=$(grep "Accepted password.*$ip" /var/log/auth.log)
        if [ -n "$success" ]; then
            echo "=== ACCOUNT COMPROMISE ==="
            echo "IP: $ip | Failed: $fails"
            echo "Success: $success"
        fi
    fi
done

# Find IPs failing against multiple usernames (password spraying)
grep "Failed password" /var/log/auth.log | awk '{print $11, $9}' | sort -u | awk '{count[$1]++; users[$1]=users[$1]" "$2} END{for(ip in count) if(count[ip] > 3) print "PASSWORD SPRAY:", ip, "tried", count[ip], "usernames:", users[ip]}'

# Find logins outside business hours (before 8am or after 6pm)
grep "Accepted password" /var/log/auth.log | awk '{split($3, t, ":"); if (t[1]+0 < 8 || t[1]+0 >= 18) print $0}'

# Watch auth.log live for login activity
tail -f /var/log/auth.log | grep "Accepted\|Failed"

# Watch live for brute force
tail -f /var/log/auth.log | awk '/Failed password/{count[$11]++; if(count[$11]>5) print "BRUTE FORCE:", $11, count[$11]}'

# Find all new user accounts created
grep "new user" /var/log/auth.log

# Find all sudo commands executed
grep "sudo.*COMMAND" /var/log/auth.log | awk -F'COMMAND=' '{print $2}'

# Find failed sudo attempts
grep "NOT in sudoers\|incorrect password attempts" /var/log/auth.log

# Find recent login history
last -20

# Find all users on the system
awk -F: '$3 >= 1000 {print $1, $3, $6}' /etc/passwd

# ================================================================
# SECTION 2 — WEB SERVER LOG ANALYSIS

# Top 5 most frequent IPs
awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head -5

# Top 10 most requested URLs
awk '{print $7}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head -10

# Count all HTTP status codes
awk '{print $9}' /var/log/nginx/access.log | sort | uniq -c | sort -rn

# Find all 404 errors
grep " 404 " /var/log/nginx/access.log | awk '{print $1, $7}' | sort | uniq -c | sort -rn

# Find IPs making more than 100 requests
awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c | awk '$1 > 100 {print $2, $1}'

# Find all POST requests
grep '"POST' /var/log/nginx/access.log | awk '{print $1, $7}'

# Find requests from specific IP
grep "^182.74.120.9" /var/log/nginx/access.log

# Find largest responses (potential data exfiltration)
awk '{print $10, $1, $7}' /var/log/nginx/access.log | sort -rn | head -10

# Watch web server live for 404 errors
tail -f /var/log/nginx/access.log | grep " 404 "

# Find requests to admin paths
grep -E "/(admin|wp-admin|phpmyadmin|manager|console|dashboard)" /var/log/nginx/access.log | awk '{print $1, $7}' | sort | uniq -c | sort -rn

# Find scanner user agents
awk -F'"' '{print $6}' /var/log/nginx/access.log | grep -iE "nikto|nmap|sqlmap|dirbuster|masscan" | sort | uniq -c | sort -rn

# ================================================================
# SECTION 3 — ATTACK DETECTION

# Find potential SQL injection attempts
grep -iE "(union|select|insert|drop|--|%27|%3D|1=1)" /var/log/nginx/access.log | awk '{print $1, $7}'

# Find potential XSS attempts
grep -iE "(<script|onerror=|javascript:|alert\(|document\.cookie)" /var/log/nginx/access.log | awk '{print $1, $7}'

# Find directory traversal attempts
grep -E "\.\./|\.\.%2F|%2E%2E" /var/log/nginx/access.log | awk '{print $1, $7}'

# Find port scan indicators in firewall logs
grep "UFW BLOCK" /var/log/kern.log | grep -oE 'SRC=[0-9.]+' | sed 's/SRC=//' | sort | uniq -c | awk '$1 > 20 {print $2, "blocked packets:", $1}'

# Find suspicious outbound connections on unusual ports
ss -tnp | awk '$4 !~ /:80$|:443$|:22$|:53$/ && $1=="ESTAB" {print}'

# Find connections to port 4444 (reverse shell indicator)
ss -tnp | grep ":4444"

# Find potential reverse shells in process list
ps aux | grep -E "nc |netcat|bash -i|/dev/tcp" | grep -v grep

# Find 404 spike followed by 200 (directory brute force then access)
awk '{print $1, $9}' /var/log/nginx/access.log | awk '$2==404{fails[$1]++} $2==200{success[$1]++} END{for(ip in fails) if(fails[ip] > 20 && ip in success) print "DIR BRUTE + ACCESS:", ip, "404s:", fails[ip], "200s:", success[ip]}'

# Detect large outbound transfers per IP (data exfiltration)
awk '{print $1, $10}' /var/log/nginx/access.log | awk '{if($2 ~ /^[0-9]+$/) bytes[$1]+=$2; count[$1]++} END{for(ip in bytes) if(bytes[ip] > 10000000) print "EXFIL ALERT:", ip, "downloaded", bytes[ip]/1024/1024 "MB in", count[ip], "requests"}'

# ================================================================
# SECTION 4 — FILE AND SYSTEM FORENSICS

# Find files modified in last 24 hours
find /var/www /tmp /home -mtime -1 -type f 2>/dev/null

# Find SUID binaries (privilege escalation risk)
find / -perm -4000 2>/dev/null

# Find unusual SUID binaries (not in standard paths)
find / -perm -4000 2>/dev/null | grep -vE "^(/usr/bin/|/usr/sbin/|/bin/|/sbin/)"

# Find hidden files in web directory (webshell detection)
find /var/www -name ".*" -type f 2>/dev/null

# Find recently created PHP files (webshell detection)
find /var/www -name "*.php" -newer /var/www/html/index.php 2>/dev/null

# Hash a file for VirusTotal lookup
sha256sum suspicious_file.exe | awk '{print $1}'

# Check SSH authorized keys for all users
find /home /root -name "authorized_keys" 2>/dev/null | while read f; do echo "=== $f ==="; cat "$f"; done

# Find all cron jobs across all users
for user in $(cut -f1 -d: /etc/passwd); do crontab -l -u "$user" 2>/dev/null | grep -v "^#" | grep -v "^$" | while read job; do echo "$user: $job"; done; done

# Extract all IPs from a log file
grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' /var/log/auth.log | sort | uniq -c | sort -rn

# ================================================================
# SECTION 5 — CORRELATION RULES

# Full brute force to compromise correlation
grep "Failed password" /var/log/auth.log | awk '{print $11}' | sort -u | while read ip; do
    fails=$(grep "Failed password.*$ip" /var/log/auth.log | wc -l)
    if [ "$fails" -gt 5 ]; then
        success=$(grep "Accepted password.*$ip" /var/log/auth.log)
        if [ -n "$success" ]; then
            echo "=== ACCOUNT COMPROMISE DETECTED ==="
            echo "IP: $ip | Failed: $fails"
            echo "Success: $success"
            echo "Post-compromise:"
            grep "$ip" /var/log/auth.log | grep -v "Failed\|Accepted" | tail -5
        fi
    fi
done

# Successful login followed by sudo (privilege escalation chain)
grep "Accepted password" /var/log/auth.log | awk '{print $9, $11}' | while read user ip; do
    sudo_usage=$(grep "sudo.*$user.*COMMAND" /var/log/auth.log)
    if [ -n "$sudo_usage" ]; then
        echo "=== PRIV ESC CHAIN ==="
        echo "User $user logged in from $ip"
        echo "$sudo_usage" | awk -F'COMMAND=' '{print "  =>", $2}'
    fi
done

# Port scan followed by login attempt
grep "UFW BLOCK" /var/log/kern.log | grep -oE 'SRC=[0-9.]+' | sed 's/SRC=//' | sort | uniq -c | awk '$1 > 20 {print $2}' | while read ip; do
    echo "Scanner: $ip"
    echo "  Blocked: $(grep "UFW BLOCK.*SRC=$ip" /var/log/kern.log | wc -l)"
    echo "  Web requests: $(grep "$ip" /var/log/nginx/access.log | wc -l)"
    echo "  SSH attempts: $(grep "Failed password.*$ip" /var/log/auth.log | wc -l)"
    echo "  SSH success: $(grep "Accepted password.*$ip" /var/log/auth.log | wc -l)"
done

# Lateral movement detection
grep "Accepted password" /var/log/auth.log | awk '{print $9, $11}' | sort | uniq | awk '{count[$1]++; ips[$1]=ips[$1]" "$2} END{for(user in count) if(count[user] > 3) print "LATERAL MOVEMENT:", user, "on", count[user], "systems:", ips[user]}'

# Cross-log correlation for suspicious IP
target_ip="182.74.120.9"
echo "=== Cross-Log Correlation for $target_ip ==="
echo "nginx requests: $(grep "$target_ip" /var/log/nginx/access.log | wc -l)"
echo "auth failures:  $(grep "Failed password.*$target_ip" /var/log/auth.log | wc -l)"
echo "auth success:   $(grep "Accepted password.*$target_ip" /var/log/auth.log | wc -l)"
echo "fw blocks:      $(grep "UFW BLOCK.*SRC=$target_ip" /var/log/kern.log | wc -l)"

# Full incident timeline for specific IP
target="182.74.120.9"
echo "=== Full Timeline for $target ==="
echo "--- Web ---" && grep "$target" /var/log/nginx/access.log | awk '{print $4, $7, $9}'
echo "--- Auth ---" && grep "$target" /var/log/auth.log | awk '{print $1, $2, $3, $6}'
echo "--- Firewall ---" && grep "SRC=$target" /var/log/kern.log | grep "UFW BLOCK" | awk '{print $1, $2, $3}'
echo "--- Summary ---"
echo "Failed logins: $(grep "Failed password.*$target" /var/log/auth.log | wc -l)"
echo "Successful logins: $(grep "Accepted password.*$target" /var/log/auth.log | wc -l)"
echo "Web requests: $(grep "$target" /var/log/nginx/access.log | wc -l)"

# ================================================================
# SECTION 6 — API SCRIPTS (COPY AND USE)
# ================================================================

# --- VT IP CHECKER: Save as vt_ip.sh ---
# api_key="YOUR_KEY"
# file="$1"
# request_times=()
# check_rate_limit() {
#     current_time=$(date +%s); valid_times=()
#     for t in "${request_times[@]}"; do
#         if (( current_time - t < 60 )); then valid_times+=("$t"); fi
#     done
#     request_times=("${valid_times[@]}")
#     if (( ${#request_times[@]} >= 4 )); then
#         oldest_time="${request_times[0]}"
#         wait_time=$(( 60 - (current_time - oldest_time) ))
#         sleep "$wait_time"
#     fi
# }
# while read -r line; do
#     ip=$(echo "$line" | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b')
#     [ -z "$ip" ] && continue
#     check_rate_limit
#     http_code=$(curl -s --request GET \
#         --url "https://www.virustotal.com/api/v3/ip_addresses/$ip" \
#         --header 'accept: application/json' \
#         --header "x-apikey: $api_key" \
#         -o response.json -w "%{http_code}")
#     [ $? -ne 0 ] && echo "Network error: $ip" && continue
#     [ "$http_code" == "429" ] && sleep 60 && continue
#     [ "$http_code" != "200" ] && echo "HTTP error $http_code: $ip" && continue
#     request_times+=("$(date +%s)")
#     malscore=$(jq -r '.data.attributes.last_analysis_stats.malicious' response.json)
#     [ "$malscore" == "null" ] || [ -z "$malscore" ] && echo "No data: $ip" && continue
#     if (( malscore > 10 )); then echo "MALICIOUS — $ip — $malscore"
#     elif (( malscore > 5 )); then echo "SUSPICIOUS — $ip — $malscore"
#     else echo "BENIGN — $ip"; fi
# done < "$file"

# --- VT URL CHECKER: Same as IP but add these 2 lines before curl ---
# url=$(echo "$line" | grep -oP 'https?://[^ ,]+')
# encoded=$(echo -n "$url" | base64 | tr '+/' '_-' | tr -d '=')
# endpoint: /api/v3/urls/$encoded

# --- VT HASH CHECKER: Same structure but ---
# digest=$(sha256sum "$file" | awk '{print $1}')
# endpoint: /api/v3/files/$digest
# No while loop for single file version

# --- URLHAUS CHECKER ---
# curl -s --request POST \
#     --url "https://urlhaus-api.abuse.ch/v1/url/" \
#     --header "Auth-Key: $auth_key" \
#     --data "url=$url" -o response.json
# status=$(jq -r '.query_status' response.json)
# "ok" = MALICIOUS | "no_results" = BENIGN

# ================================================================
# SECTION 7 — QUICK REFERENCE
# ================================================================

# KEY PATTERNS
# Extract IPs:        grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b'
# Extract URLs:       grep -oP 'https?://[^ ,]+'
# Count + sort:       sort | uniq -c | sort -rn
# Filter by count:    awk '$1 > N {print}'
# Top N:              head -N
# Live monitor:       tail -f logfile | grep "PATTERN"
# Base64 URL:         echo -n "$url" | base64 | tr '+/' '_-' | tr -d '='
# SHA256:             sha256sum file | awk '{print $1}'
# jq malicious:       jq -r '.data.attributes.last_analysis_stats.malicious' response.json

# VT ENDPOINTS
# IP:   https://www.virustotal.com/api/v3/ip_addresses/$ip
# URL:  https://www.virustotal.com/api/v3/urls/$base64_encoded_url
# Hash: https://www.virustotal.com/api/v3/files/$sha256_hash
# Header: x-apikey: YOUR_KEY

# URLHAUS
# POST https://urlhaus-api.abuse.ch/v1/url/
# Header: Auth-Key: YOUR_KEY
# Data: url=$url
# ok = MALICIOUS | no_results = BENIGN

# HTTP STATUS CODES
# 200 = Success
# 401 = Invalid API key
# 404 = Not in database
# 429 = Rate limit hit
# 500 = Server error

# WINDOWS EVENT IDs
# 4624 = Successful login     4625 = Failed login
# 4720 = New user created     4728 = Added to admin group
# 4698 = Scheduled task       4688 = New process
# 4104 = PowerShell logged    1102 = Log cleared
# 4672 = Admin privileges     4662 = DCSync

# LOGON TYPES
# 2=Interactive  3=Network  5=Service  8=Cleartext  10=RDP

# STATUS CODES IN 4625
# 0xC000006A = Wrong password
# 0xC0000064 = Username doesnt exist
# 0xC0000234 = Account locked

# MITRE QUICK MAP
# T1110=Brute Force      T1078=Valid Accounts    T1136=Create Account
# T1053=Sched Task       T1548=Priv Esc SUID     T1070=Log Clearing
# T1021=Lateral Move     T1190=SQLi              T1059=Cmd Injection
# T1566=Phishing         T1003=Cred Dumping      T1486=Ransomware
# T1558=Golden Ticket    T1552=SSRF Metadata

# SECURITY HEADERS
# Strict-Transport-Security: max-age=31536000   = HSTS (no SSL strip)
# X-Frame-Options: DENY                         = No clickjacking
# Content-Security-Policy: script-src 'nonce-X' = No XSS execution
# X-Content-Type-Options: nosniff               = No MIME sniffing
# X-XSS-Protection: 1; mode=block               = Legacy XSS filter
# Set-Cookie: Secure; HttpOnly; SameSite=Strict  = Cookie protection

# OSINT ANALYSIS STEPS
# 1. Wayback Machine: web.archive.org/web/YEAR*/domain
#    - Check URL for HTTP vs HTTPS and port
# 2. Page source: Ctrl+F for csrf, token, iframe, autocomplete, http://
# 3. curl -I https://domain (current headers)
# 4. Network tab > main request > Response Headers > x-archive-orig-* (historical headers)
# 5. viewdns.info/iphistory/?domain=X (DNS history)
# 6. crt.sh/?q=domain&match=exact (certificate history)

