#!/bin/bash
# ============================================================
# SOC ANALYST BASH SCRIPTING CHEAT SHEET
# Zoho Interview Preparation — Complete Q&A
# ============================================================

# ============================================================
# SECTION 1 — LOG ANALYSIS ONE-LINERS
# ============================================================

# Q1: Top 5 most frequent IPs from nginx access log
awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head -5

# Q2: Top 10 most frequent IPs
awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head -10

# Q3: Bottom 5 least frequent IPs
awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -n | head -5

# Q4: Count failed SSH login attempts per username
grep "Failed password" /var/log/auth.log | awk '{print $9}' | sort | uniq -c | sort -rn

# Q5: Count failed SSH login attempts per source IP
grep "Failed password" /var/log/auth.log | awk '{print $11}' | sort | uniq -c | sort -rn

# Q6: Find all successful SSH logins
grep "Accepted password" /var/log/auth.log | awk '{print $9, $11}'

# Q7: Find all IPs that made more than 100 requests
awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c | awk '$1 > 100 {print $2, $1}'

# Q8: Find all 404 errors in nginx access log
grep " 404 " /var/log/nginx/access.log | awk '{print $1, $7}' | sort | uniq -c | sort -rn

# Q9: Find all POST requests in access log
grep '"POST' /var/log/nginx/access.log | awk '{print $1, $7}' | sort | uniq -c | sort -rn

# Q10: Count HTTP status codes
awk '{print $9}' /var/log/nginx/access.log | sort | uniq -c | sort -rn

# Q11: Find requests from a specific IP
grep "^192.168.1.1" /var/log/nginx/access.log

# Q12: Find all sudo commands run today
grep "sudo" /var/log/auth.log | grep "$(date '+%b %e')"

# Q13: Find new user accounts created
grep "new user" /var/log/auth.log | awk '{print $8, $10}'

# Q14: Find all cron job executions
grep "CRON" /var/log/syslog | tail -20

# Q15: Monitor auth.log in real time
tail -f /var/log/auth.log | grep "Failed\|Accepted\|sudo"

# Q16: Count unique IPs in access log
awk '{print $1}' /var/log/nginx/access.log | sort -u | wc -l

# Q17: Find largest requests by bytes
awk '{print $10, $1, $7}' /var/log/nginx/access.log | sort -rn | head -10

# Q18: Find all requests in last hour
awk -v date="$(date '+%d/%b/%Y:%H')" '$4 ~ date' /var/log/nginx/access.log

# Q19: Extract all URLs from access log
awk '{print $7}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head -20

# Q20: Find potential SQL injection attempts in access log
grep -E "union|select|insert|drop|--|\%27|\%22" /var/log/nginx/access.log | awk '{print $1, $7}'

# Q21: Find potential directory traversal attempts
grep -E "\.\./|\.\.%2F|%2E%2E" /var/log/nginx/access.log | awk '{print $1, $7}'

# Q22: Find all IPs that got 401 unauthorized
grep " 401 " /var/log/nginx/access.log | awk '{print $1}' | sort | uniq -c | sort -rn

# Q23: Detect brute force — IPs with more than 10 failed logins
grep "Failed password" /var/log/auth.log | awk '{print $11}' | sort | uniq -c | awk '$1 > 10 {print $2, $1}'

# Q24: Find all SSH logins outside business hours (before 8am or after 6pm)
grep "Accepted password" /var/log/auth.log | awk '{
    split($3, time, ":")
    if (time[1] < 8 || time[1] >= 18)
        print $0
}'

# Q25: Count requests per hour to find traffic spikes
awk '{print $4}' /var/log/nginx/access.log | cut -d: -f2 | sort | uniq -c

# ============================================================
# SECTION 2 — FILE OPERATIONS
# ============================================================

# Q26: Find files modified in last 24 hours
find /var/www -mtime -1 -type f

# Q27: Find SUID files (privilege escalation risk)
find / -perm -4000 2>/dev/null

# Q28: Find world-writable files
find / -perm -o+w -type f 2>/dev/null

# Q29: Compute SHA256 hash of a file
sha256sum /path/to/file | awk '{print $1}'

# Q30: Find files larger than 100MB (potential data staging)
find / -size +100M -type f 2>/dev/null

# ============================================================
# SECTION 3 — NETWORK COMMANDS
# ============================================================

# Q31: Show all active network connections
ss -tunaP

# Q32: Show listening ports
ss -tlnp

# Q33: DNS lookup
nslookup zoho.com
dig zoho.com

# Q34: Reverse DNS lookup
dig -x 8.8.8.8

# Q35: Check if port is open
nc -zv zoho.com 443

# Q36: Trace route to destination
traceroute zoho.com

# ============================================================
# SECTION 4 — FULL SCRIPTS
# ============================================================

# ============================================================
# Q37: VIRUSTOTAL IP CHECKER WITH RATE LIMITING
# Usage: ./vt_ip.sh sample_ips.txt
# ============================================================
cat << 'EOF' > /dev/null
#!/bin/bash
api_key="YOUR_API_KEY"
file="$1"
request_times=()

check_rate_limit() {
    current_time=$(date +%s)
    valid_times=()
    for t in "${request_times[@]}"; do
        if (( current_time - t < 60 )); then
            valid_times+=("$t")
        fi
    done
    request_times=("${valid_times[@]}")
    if (( ${#request_times[@]} >= 4 )); then
        oldest_time="${request_times[0]}"
        wait_time=$(( 60 - (current_time - oldest_time) ))
        echo "Rate limit reached, waiting ${wait_time}s..."
        sleep "$wait_time"
    fi
}

while read -r line; do
    ip=$(echo "$line" | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b')
    [ -z "$ip" ] && continue

    check_rate_limit

    http_code=$(curl -s --request GET \
        --url "https://www.virustotal.com/api/v3/ip_addresses/$ip" \
        --header 'accept: application/json' \
        --header "x-apikey: $api_key" \
        -o response.json \
        -w "%{http_code}")

    if [[ $? -ne 0 ]]; then
        echo "Network error for $ip"
        continue
    fi

    if [[ "$http_code" == "429" ]]; then
        echo "Rate limit hit, sleeping 60s..."
        sleep 60
        continue
    fi

    if [[ "$http_code" != "200" ]]; then
        echo "HTTP error $http_code for $ip"
        continue
    fi

    request_times+=("$(date +%s)")

    malscore=$(jq -r '.data.attributes.last_analysis_stats.malicious' response.json)

    if [[ "$malscore" == "null" || -z "$malscore" ]]; then
        echo "No data: $ip"
        continue
    fi

    if (( malscore > 10 )); then
        category="MALICIOUS"
    elif (( malscore > 5 )); then
        category="SUSPICIOUS"
    elif (( malscore >= 1 )); then
        category="INVESTIGATE"
    else
        category="BENIGN"
    fi

    echo "$ip — $category — score: $malscore"
done < "$file"
EOF

# ============================================================
# Q38: VIRUSTOTAL URL CHECKER WITH BASE64 ENCODING
# Usage: ./vt_url.sh urlsample.txt
# ============================================================
cat << 'EOF' > /dev/null
#!/bin/bash
api_key="YOUR_API_KEY"
file="$1"
request_times=()

check_rate_limit() {
    current_time=$(date +%s)
    valid_times=()
    for t in "${request_times[@]}"; do
        if (( current_time - t < 60 )); then
            valid_times+=("$t")
        fi
    done
    request_times=("${valid_times[@]}")
    if (( ${#request_times[@]} >= 4 )); then
        oldest_time="${request_times[0]}"
        wait_time=$(( 60 - (current_time - oldest_time) ))
        echo "Rate limit reached, waiting ${wait_time}s..."
        sleep "$wait_time"
    fi
}

while read -r line; do
    url=$(echo "$line" | grep -oP 'https?://[^ ,]+')
    [ -z "$url" ] && continue

    # Base64 encode URL for VT endpoint
    encoded=$(echo -n "$url" | base64 | tr '+/' '_-' | tr -d '=')

    check_rate_limit

    http_code=$(curl -s --request GET \
        --url "https://www.virustotal.com/api/v3/urls/$encoded" \
        --header 'accept: application/json' \
        --header "x-apikey: $api_key" \
        -o response.json \
        -w "%{http_code}")

    if [[ $? -ne 0 ]]; then
        echo "Network error for $url"
        continue
    fi

    if [[ "$http_code" == "429" ]]; then
        echo "Rate limit hit, sleeping 60s..."
        sleep 60
        continue
    fi

    if [[ "$http_code" != "200" ]]; then
        echo "HTTP error $http_code for $url"
        continue
    fi

    request_times+=("$(date +%s)")

    malscore=$(jq -r '.data.attributes.last_analysis_stats.malicious' response.json)

    if [[ "$malscore" == "null" || -z "$malscore" ]]; then
        echo "No data: $url"
        continue
    fi

    if (( malscore > 10 )); then
        category="MALICIOUS"
    elif (( malscore > 5 )); then
        category="SUSPICIOUS"
    elif (( malscore >= 1 )); then
        category="INVESTIGATE"
    else
        category="BENIGN"
    fi

    echo "$url — $category — score: $malscore"
done < "$file"
EOF

# ============================================================
# Q39: VIRUSTOTAL SINGLE FILE HASH CHECKER
# Usage: ./vt_hash_single.sh eicar.txt
# ============================================================
cat << 'EOF' > /dev/null
#!/bin/bash
api_key="YOUR_API_KEY"
file="$1"

[ -z "$file" ] && { echo "Usage: $0 <file>"; exit 1; }
[ ! -f "$file" ] && { echo "File not found: $file"; exit 1; }

digest=$(sha256sum "$file" | awk '{print $1}')
echo "SHA256: $digest"

http_code=$(curl -s --request GET \
    --url "https://www.virustotal.com/api/v3/files/$digest" \
    --header 'accept: application/json' \
    --header "x-apikey: $api_key" \
    -o response.json \
    -w "%{http_code}")

if [[ $? -ne 0 ]]; then
    echo "Network error"
    exit 1
fi

if [[ "$http_code" == "404" ]]; then
    echo "File not in VirusTotal database"
    exit 0
fi

if [[ "$http_code" != "200" ]]; then
    echo "HTTP error: $http_code"
    exit 1
fi

malscore=$(jq -r '.data.attributes.last_analysis_stats.malicious' response.json)

if [[ "$malscore" == "null" || -z "$malscore" ]]; then
    echo "No analysis data available"
    exit 0
fi

if (( malscore > 10 )); then
    echo "MALICIOUS — $file — $malscore engines detected"
elif (( malscore > 0 )); then
    echo "SUSPICIOUS — $file — $malscore engines detected"
else
    echo "BENIGN — $file — 0 engines detected"
fi
EOF

# ============================================================
# Q40: VIRUSTOTAL MULTIPLE FILES HASH CHECKER
# Usage: ./vt_hash_multi.sh filelist.txt
# ============================================================
cat << 'EOF' > /dev/null
#!/bin/bash
api_key="YOUR_API_KEY"
file="$1"

while read -r filepath; do
    [ -z "$filepath" ] && continue
    [ ! -f "$filepath" ] && { echo "File not found: $filepath"; continue; }

    digest=$(sha256sum "$filepath" | awk '{print $1}')

    http_code=$(curl -s --request GET \
        --url "https://www.virustotal.com/api/v3/files/$digest" \
        --header 'accept: application/json' \
        --header "x-apikey: $api_key" \
        -o response.json \
        -w "%{http_code}")

    if [[ $? -ne 0 ]]; then
        echo "Network error: $filepath"
        continue
    fi

    if [[ "$http_code" == "404" ]]; then
        echo "Not in database: $filepath"
        continue
    fi

    if [[ "$http_code" != "200" ]]; then
        echo "HTTP error $http_code: $filepath"
        continue
    fi

    malscore=$(jq -r '.data.attributes.last_analysis_stats.malicious' response.json)

    if [[ "$malscore" == "null" || -z "$malscore" ]]; then
        echo "No data: $filepath"
        continue
    fi

    if (( malscore > 10 )); then
        echo "MALICIOUS — $filepath — $malscore engines"
    elif (( malscore > 0 )); then
        echo "SUSPICIOUS — $filepath — $malscore engines"
    else
        echo "BENIGN — $filepath"
    fi
done < "$file"
EOF

# ============================================================
# Q41: URLHAUS URL CHECKER
# Usage: ./urlhaus.sh urlsample.txt
# ============================================================
cat << 'EOF' > /dev/null
#!/bin/bash
auth_key="YOUR_URLHAUS_KEY"
file="$1"

while read -r line; do
    url=$(echo "$line" | grep -oP 'https?://[^ ,]+')
    [ -z "$url" ] && continue

    curl -s --request POST \
        --url "https://urlhaus-api.abuse.ch/v1/url/" \
        --header "Auth-Key: $auth_key" \
        --data "url=$url" \
        -o response.json

    status=$(jq -r '.query_status' response.json)

    if [[ "$status" == "ok" ]]; then
        threat=$(jq -r '.threat' response.json)
        echo "MALICIOUS — $url — $threat"
    elif [[ "$status" == "no_results" ]]; then
        echo "BENIGN — $url"
    else
        echo "UNKNOWN — $url — $status"
    fi

    sleep 1
done < "$file"
EOF

# ============================================================
# Q42: COMBINED VT + URLHAUS URL CHECKER
# Usage: ./combined_url.sh urlsample.txt
# ============================================================
cat << 'EOF' > /dev/null
#!/bin/bash
api_key="YOUR_VT_API_KEY"
auth_key="YOUR_URLHAUS_KEY"
file="$1"
request_times=()

check_rate_limit() {
    current_time=$(date +%s)
    valid_times=()
    for t in "${request_times[@]}"; do
        if (( current_time - t < 60 )); then
            valid_times+=("$t")
        fi
    done
    request_times=("${valid_times[@]}")
    if (( ${#request_times[@]} >= 4 )); then
        oldest_time="${request_times[0]}"
        wait_time=$(( 60 - (current_time - oldest_time) ))
        sleep "$wait_time"
    fi
}

while read -r line; do
    url=$(echo "$line" | grep -oP 'https?://[^ ,]+')
    [ -z "$url" ] && continue

    # --- VirusTotal Check ---
    encoded=$(echo -n "$url" | base64 | tr '+/' '_-' | tr -d '=')
    check_rate_limit

    vt_code=$(curl -s --request GET \
        --url "https://www.virustotal.com/api/v3/urls/$encoded" \
        --header 'accept: application/json' \
        --header "x-apikey: $api_key" \
        -o vt_response.json \
        -w "%{http_code}")

    request_times+=("$(date +%s)")
    vt_score=0
    if [[ "$vt_code" == "200" ]]; then
        vt_score=$(jq -r '.data.attributes.last_analysis_stats.malicious' vt_response.json)
        [[ "$vt_score" == "null" ]] && vt_score=0
    fi

    # --- URLhaus Check ---
    curl -s --request POST \
        --url "https://urlhaus-api.abuse.ch/v1/url/" \
        --header "Auth-Key: $auth_key" \
        --data "url=$url" \
        -o uh_response.json

    uh_status=$(jq -r '.query_status' uh_response.json)

    # --- Combined Verdict ---
    if [[ "$uh_status" == "ok" ]] || (( vt_score > 10 )); then
        echo "MALICIOUS — $url — VT:$vt_score URLhaus:$uh_status"
    elif (( vt_score > 0 )); then
        echo "SUSPICIOUS — $url — VT:$vt_score URLhaus:$uh_status"
    else
        echo "BENIGN — $url — VT:$vt_score URLhaus:$uh_status"
    fi

    sleep 1
done < "$file"
EOF

# ============================================================
# Q43: BRUTE FORCE DETECTOR FROM AUTH.LOG
# Detects IPs with more than 10 failed logins
# ============================================================
cat << 'EOF' > /dev/null
#!/bin/bash
logfile="/var/log/auth.log"
threshold=10

echo "=== Brute Force Detection Report ==="
echo "Threshold: $threshold failed attempts"
echo ""

grep "Failed password" "$logfile" | \
    awk '{print $11}' | \
    sort | \
    uniq -c | \
    awk -v t="$threshold" '$1 > t {print $2, "— attempts:", $1}' | \
    sort -rn -k4
EOF

# ============================================================
# Q44: SUCCESSFUL LOGIN AFTER FAILURES DETECTOR
# Detects brute force + successful login (account compromise)
# ============================================================
cat << 'EOF' > /dev/null
#!/bin/bash
logfile="/var/log/auth.log"

echo "=== Suspicious: Successful login after multiple failures ==="

# Get IPs with more than 3 failures
grep "Failed password" "$logfile" | \
    awk '{print $11}' | \
    sort | uniq -c | \
    awk '$1 > 3 {print $2}' | while read -r ip; do
        # Check if same IP also had a successful login
        if grep -q "Accepted password.*$ip" "$logfile"; then
            fail_count=$(grep "Failed password" "$logfile" | grep -c "$ip")
            echo "ALERT: $ip — $fail_count failures then successful login"
            echo "  Last successful login:"
            grep "Accepted password.*$ip" "$logfile" | tail -1
        fi
    done
EOF

# ============================================================
# Q45: REAL-TIME AUTH.LOG MONITOR
# Alerts on suspicious activity as it happens
# ============================================================
cat << 'EOF' > /dev/null
#!/bin/bash
echo "=== Real-time Auth.log Monitor ==="
echo "Watching for suspicious activity..."

tail -f /var/log/auth.log | while read -r line; do
    # Successful login
    if echo "$line" | grep -q "Accepted password"; then
        ip=$(echo "$line" | awk '{print $11}')
        user=$(echo "$line" | awk '{print $9}')
        echo "[$(date '+%H:%M:%S')] SUCCESS LOGIN — User: $user IP: $ip"
    fi

    # Failed login
    if echo "$line" | grep -q "Failed password"; then
        ip=$(echo "$line" | awk '{print $11}')
        user=$(echo "$line" | awk '{print $9}')
        echo "[$(date '+%H:%M:%S')] FAILED LOGIN — User: $user IP: $ip"
    fi

    # New user created
    if echo "$line" | grep -q "new user"; then
        echo "[$(date '+%H:%M:%S')] NEW USER CREATED — $line"
    fi

    # Sudo usage
    if echo "$line" | grep -q "sudo.*COMMAND"; then
        echo "[$(date '+%H:%M:%S')] SUDO COMMAND — $line"
    fi
done
EOF

# ============================================================
# Q46: SQL INJECTION DETECTOR FROM ACCESS LOG
# ============================================================
cat << 'EOF' > /dev/null
#!/bin/bash
logfile="/var/log/nginx/access.log"

echo "=== Potential SQL Injection Attempts ==="
grep -iE "(union|select|insert|drop|delete|update|exec|script|\%27|\%22|'|\")" \
    "$logfile" | \
    awk '{print $1, $7}' | \
    sort | uniq -c | sort -rn | \
    head -20
EOF

# ============================================================
# Q47: PORT SCAN DETECTOR FROM FIREWALL LOGS
# ============================================================
cat << 'EOF' > /dev/null
#!/bin/bash
logfile="/var/log/kern.log"

echo "=== Potential Port Scanners ==="
grep "UFW BLOCK" "$logfile" | \
    grep -oE 'SRC=[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | \
    sed 's/SRC=//' | \
    sort | uniq -c | \
    awk '$1 > 20 {print $2, "— blocked packets:", $1}' | \
    sort -rn -k4
EOF

# ============================================================
# Q48: LOG MERGER AND SORTER (MULTIPLE SERVERS)
# Merges logs from multiple files sorted by timestamp
# Usage: ./merge_logs.sh server1.log server2.log server3.log
# ============================================================
cat << 'EOF' > /dev/null
#!/bin/bash
output="merged_sorted.log"
> "$output"

for logfile in "$@"; do
    if [ -f "$logfile" ]; then
        cat "$logfile" >> "$output"
    fi
done

sort -k4 "$output" > sorted_merged.log
echo "Merged and sorted $(wc -l < sorted_merged.log) lines into sorted_merged.log"
EOF

# ============================================================
# Q49: IP REPUTATION CHECKER (VT + ABUSE CHECK)
# Checks single IP across multiple threat intel sources
# ============================================================
cat << 'EOF' > /dev/null
#!/bin/bash
api_key="YOUR_VT_API_KEY"
ip="$1"

[ -z "$ip" ] && { echo "Usage: $0 <ip>"; exit 1; }

echo "=== Threat Intelligence Report for $ip ==="

# VirusTotal check
http_code=$(curl -s --request GET \
    --url "https://www.virustotal.com/api/v3/ip_addresses/$ip" \
    --header "x-apikey: $api_key" \
    -o vt_response.json \
    -w "%{http_code}")

if [[ "$http_code" == "200" ]]; then
    malscore=$(jq -r '.data.attributes.last_analysis_stats.malicious' vt_response.json)
    harmless=$(jq -r '.data.attributes.last_analysis_stats.harmless' vt_response.json)
    country=$(jq -r '.data.attributes.country' vt_response.json)
    echo "VirusTotal:"
    echo "  Malicious engines: $malscore"
    echo "  Harmless engines: $harmless"
    echo "  Country: $country"
else
    echo "VirusTotal: HTTP $http_code"
fi

# DNS reverse lookup
echo ""
echo "Reverse DNS:"
dig -x "$ip" +short

# WHOIS
echo ""
echo "WHOIS (ASN):"
whois "$ip" | grep -E "OrgName|NetName|CIDR|Country" | head -5
EOF

# ============================================================
# Q50: INCIDENT TIMELINE BUILDER
# Extracts all activity for a specific IP across all logs
# ============================================================
cat << 'EOF' > /dev/null
#!/bin/bash
target_ip="$1"
[ -z "$target_ip" ] && { echo "Usage: $0 <ip>"; exit 1; }

echo "=== Incident Timeline for $target_ip ==="
echo ""

echo "--- Nginx Access Log ---"
grep "$target_ip" /var/log/nginx/access.log | \
    awk '{print $4, $6, $7, $9}' | sort

echo ""
echo "--- Auth Log ---"
grep "$target_ip" /var/log/auth.log | \
    awk '{print $1, $2, $3, $5, $6}' | sort

echo ""
echo "--- Firewall Blocks ---"
grep "$target_ip" /var/log/kern.log | grep "UFW BLOCK" | \
    awk '{print $1, $2, $3}' | sort

echo ""
echo "--- Summary ---"
auth_fails=$(grep "Failed password.*$target_ip" /var/log/auth.log | wc -l)
auth_success=$(grep "Accepted password.*$target_ip" /var/log/auth.log | wc -l)
web_requests=$(grep "$target_ip" /var/log/nginx/access.log | wc -l)
fw_blocks=$(grep "$target_ip" /var/log/kern.log | grep -c "UFW BLOCK")

echo "Failed logins: $auth_fails"
echo "Successful logins: $auth_success"
echo "Web requests: $web_requests"
echo "Firewall blocks: $fw_blocks"

if [[ $auth_fails -gt 10 && $auth_success -gt 0 ]]; then
    echo ""
    echo "*** HIGH ALERT: Brute force followed by successful login ***"
    echo "MITRE: T1110 (Brute Force) -> T1078 (Valid Accounts)"
fi
EOF

# ============================================================
# QUICK REFERENCE — KEY ONE-LINERS
# ============================================================

# Extract IPs:          grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b'
# Extract URLs:         grep -oP 'https?://[^ ,]+'
# Extract emails:       grep -oE '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
# Base64 encode URL:    echo -n "$url" | base64 | tr '+/' '_-' | tr -d '='
# SHA256 hash:          sha256sum file | awk '{print $1}'
# Count lines:          wc -l
# Sort + count:         sort | uniq -c | sort -rn
# Filter by count:      awk '$1 > N {print}'
# Real-time monitor:    tail -f /var/log/auth.log
# Current timestamp:    date +%s
# Rate limit check:     (( ${#array[@]} >= 4 ))
# jq malicious score:   jq -r '.data.attributes.last_analysis_stats.malicious' response.json
# VT IP endpoint:       https://www.virustotal.com/api/v3/ip_addresses/$ip
# VT URL endpoint:      https://www.virustotal.com/api/v3/urls/$encoded
# VT hash endpoint:     https://www.virustotal.com/api/v3/files/$hash
# URLhaus endpoint:     POST https://urlhaus-api.abuse.ch/v1/url/ --data "url=$url"
# URLhaus malicious:    query_status == "ok"
# URLhaus benign:       query_status == "no_results"

# ============================================================
# SECTION 5 — ADVANCED ONE-LINERS AND SCRIPTS
# ============================================================

# Q51: Find IPs that got 200 response but also had 404s (recon + access)
awk '{print $1, $9}' /var/log/nginx/access.log | \
    awk '$2==404{a[$1]++} $2==200{b[$1]++} END{for(ip in a) if(ip in b) print ip, "404s:", a[ip], "200s:", b[ip]}'

# Q52: Find user agents that look like scanners
awk -F'"' '{print $6}' /var/log/nginx/access.log | \
    grep -iE "nikto|nmap|masscan|sqlmap|dirbuster|gobuster|wfuzz|burp" | \
    sort | uniq -c | sort -rn

# Q53: Find requests with suspicious query strings (XSS attempts)
grep -E "(<script|javascript:|onerror=|onload=|alert\(|\%3Cscript)" \
    /var/log/nginx/access.log | awk '{print $1, $7}' | sort | uniq -c | sort -rn

# Q54: Count requests per minute to detect DDoS
awk '{print $4}' /var/log/nginx/access.log | \
    cut -d: -f1,2,3 | sort | uniq -c | sort -rn | head -20

# Q55: Find IPs making requests to admin paths
grep -E "/(admin|wp-admin|phpmyadmin|manager|console|dashboard)" \
    /var/log/nginx/access.log | awk '{print $1, $7}' | sort | uniq -c | sort -rn

# Q56: Detect password spraying (many usernames from one IP)
grep "Failed password" /var/log/auth.log | \
    awk '{print $11, $9}' | sort | \
    awk '{count[$1]++; users[$1]=users[$1]" "$2} END{for(ip in count) if(count[ip]>5) print ip, count[ip], "users:", users[ip]}'

# Q57: Find accounts that logged in from multiple IPs (possible account sharing/compromise)
grep "Accepted password" /var/log/auth.log | \
    awk '{print $9, $11}' | sort -u | \
    awk '{count[$1]++; ips[$1]=ips[$1]" "$2} END{for(user in count) if(count[user]>2) print user, count[user], "IPs:", ips[user]}'

# Q58: Find files created after a specific time (post-compromise artifact hunting)
find /var/www /tmp /var/tmp -newer /var/log/auth.log -type f 2>/dev/null | \
    xargs ls -la 2>/dev/null

# Q59: Find hidden files in web directories (webshell detection)
find /var/www -name ".*" -type f 2>/dev/null
find /var/www -name "*.php" -newer /var/www/html/index.php 2>/dev/null

# Q60: Detect reverse shell indicators in process list
ps aux | grep -E "nc |netcat|/dev/tcp|bash -i|sh -i" | grep -v grep

# Q61: Find outbound connections on unusual ports
ss -tnp | awk '$4 !~ /:80$|:443$|:22$|:53$/ && $1=="ESTAB" {print}'

# Q62: Check for cron persistence
for user in $(cut -f1 -d: /etc/passwd); do
    crontab -l -u "$user" 2>/dev/null | grep -v "^#" | \
    while read -r job; do
        echo "User: $user — Job: $job"
    done
done

# Q63: Find SUID binaries not in standard list
find / -perm -4000 2>/dev/null | \
    grep -vE "^(/usr/bin/|/usr/sbin/|/bin/|/sbin/)" | \
    xargs ls -la 2>/dev/null

# Q64: Extract all unique domains from access log (exfiltration detection)
awk '{print $7}' /var/log/nginx/access.log | \
    grep -oP 'https?://[^/]+' | sort | uniq -c | sort -rn

# Q65: Detect large outbound transfers (data exfiltration)
awk '{if($10 > 1000000) print $1, $7, $10/1024/1024 "MB"}' \
    /var/log/nginx/access.log | sort -rn -k3

# Q66: Find all commands run via sudo
grep "sudo.*COMMAND" /var/log/auth.log | \
    awk -F'COMMAND=' '{print $2}' | sort | uniq -c | sort -rn

# Q67: Detect privilege escalation attempts via sudo -l
grep "sudo.*-l" /var/log/auth.log | awk '{print $1, $2, $3, $11}'

# Q68: Find failed sudo attempts (unauthorized privilege escalation)
grep "sudo.*NOT in sudoers\|sudo.*incorrect password" /var/log/auth.log | \
    awk '{print $1, $2, $3, $5}'

# Q69: Check for SSH key additions (persistence mechanism)
find /home -name "authorized_keys" -newer /etc/passwd 2>/dev/null | \
    while read -r keyfile; do
        echo "Modified: $keyfile"
        ls -la "$keyfile"
        cat "$keyfile"
    done

# Q70: Detect DNS tunneling indicators (high query volume to single domain)
# Requires DNS query log at /var/log/named/query.log or similar
cat /var/log/syslog | grep "named\|dnsmasq" | \
    grep -oP 'query.*for \K[^ ]+' | \
    awk -F'.' '{print $(NF-1)"."$NF}' | \
    sort | uniq -c | sort -rn | \
    awk '$1 > 100 {print "HIGH VOLUME DNS:", $2, "queries:", $1}'

# Q71: Find long domain names (DGA/tunneling indicator)
grep "query" /var/log/syslog | \
    grep -oP 'query.*for \K[^ ]+' | \
    awk '{if(length($0) > 50) print length($0), $0}' | \
    sort -rn | head -20

# Q72: Detect beaconing behavior (regular intervals to same IP)
awk '{print $4, $1}' /var/log/nginx/access.log | \
    cut -d: -f1,2 | sort | uniq -c | \
    awk '$1 > 10 {print "Possible beacon:", $3, "requests:", $1, "per hour"}'

# Q73: Hash all files in a directory and check against known good baseline
find /var/www -type f -name "*.php" | while read -r file; do
    hash=$(sha256sum "$file" | awk '{print $1}')
    echo "$hash $file"
done > current_hashes.txt
# Compare with: diff baseline_hashes.txt current_hashes.txt

# Q74: Extract IOCs (IPs, URLs, hashes) from a log file
echo "=== IPs ===" && grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' "$1" | sort -u
echo "=== URLs ===" && grep -oP 'https?://[^ ,]+' "$1" | sort -u
echo "=== SHA256 ===" && grep -oE '[a-f0-9]{64}' "$1" | sort -u
echo "=== MD5 ===" && grep -oE '[a-f0-9]{32}' "$1" | sort -u

# Q75: Full incident response script — run on suspicious host
cat << 'IRSCRIPT' > /dev/null
#!/bin/bash
echo "=== INCIDENT RESPONSE DATA COLLECTION ==="
echo "Host: $(hostname)"
echo "Date: $(date)"
echo "Collector: $(whoami)"
echo ""

echo "--- Active Network Connections ---"
ss -tunaP

echo ""
echo "--- Listening Ports ---"
ss -tlnp

echo ""
echo "--- Running Processes ---"
ps auxf

echo ""
echo "--- Recent Logins ---"
last -20

echo ""
echo "--- Failed Logins ---"
lastb -20 2>/dev/null || grep "Failed password" /var/log/auth.log | tail -20

echo ""
echo "--- Recent Files Modified ---"
find /tmp /var/tmp /home -mtime -1 -type f 2>/dev/null | xargs ls -la 2>/dev/null

echo ""
echo "--- Crontabs ---"
for user in $(cut -f1 -d: /etc/passwd); do
    crontab -l -u "$user" 2>/dev/null | grep -v "^#" | \
    while read -r job; do echo "$user: $job"; done
done

echo ""
echo "--- SUID Files ---"
find / -perm -4000 2>/dev/null

echo ""
echo "--- /etc/passwd Last Modified ---"
ls -la /etc/passwd /etc/shadow

echo ""
echo "--- Recently Created Users ---"
awk -F: '$3 >= 1000 {print $1, $3, $6}' /etc/passwd

echo ""
echo "--- SSH Authorized Keys ---"
find /home /root -name "authorized_keys" 2>/dev/null | \
    while read -r f; do echo "$f:"; cat "$f"; done
IRSCRIPT

# ============================================================
# QUICK REFERENCE — PATTERNS TO MEMORIZE
# ============================================================

# BRUTE FORCE PATTERN:
# grep "Failed password" auth.log | awk '{print $11}' | sort | uniq -c | sort -rn

# SUCCESSFUL AFTER FAILURES:
# grep "Failed\|Accepted" auth.log | grep <IP>

# TOP N FROM ANY LOG:
# awk '{print $FIELD}' logfile | sort | uniq -c | sort -rn | head -N

# FILTER BY COUNT:
# ... | awk '$1 > THRESHOLD {print}'

# REAL TIME MONITOR:
# tail -f logfile | grep "PATTERN"

# EXTRACT AND CHECK:
# grep -oE 'REGEX' file | while read item; do check "$item"; done

# TIME RANGE FILTER:
# awk '$4 >= "[01/Jan/2026:00:00:00" && $4 <= "[01/Jan/2026:23:59:59"' access.log

# MULTI-LOG SEARCH:
# grep "PATTERN" /var/log/auth.log /var/log/syslog /var/log/nginx/access.log
