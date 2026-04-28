#!/bin/bash
DOMAINS=(
    google.com facebook.com twitter.com github.com stackoverflow.com
    wikipedia.org reddit.com youtube.com amazon.com netflix.com
    linkedin.com instagram.com apple.com microsoft.com cloudflare.com
    nytimes.com bbc.com cnn.com espn.com weather.com
)

echo "[*] Sending normal DNS queries..."
for i in $(seq 1 5); do
    for domain in "${DOMAINS[@]}"; do
        dig @10.0.1.114 $domain > /dev/null
        echo "[+] Queried $domain"
        sleep 0.5
    done
done
echo "[*] Normal traffic done."
