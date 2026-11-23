#!/bin/bash
# How to use:  ./decrypt.sh alice_pkey.pem c.txt r_msg.txt

pkey=$1
in=$2
out=$3

# parse the file - grep the lines after the begin lines.. 
openssl pkey -pubin -in $in -out r_ephpubkey.pem
grep -A1 "BEGIN AES-128-CBC IV" $in | tail -1 | openssl enc -a -d > r_iv.bin
grep -A1 "BEGIN AES-128-CBC CIPHERTEXT" $in | tail -1 | openssl enc -a -d > r_ciphertext.bin
grep -A1 "BEGIN SHA256-HMAC TAG" $in | tail -1 | openssl enc -a -d > r_tag.bin

# same secret and keys
openssl pkeyutl -inkey $pkey -peerkey r_ephpubkey.pem -derive -out r_common.bin
openssl dgst -sha256 -binary r_common.bin > r_hash.bin
k1=$(head -c 16 r_hash.bin | xxd -p)
k2=$(tail -c 16 r_hash.bin | xxd -p)

# verify the tag and then decrypt
cat r_iv.bin r_ciphertext.bin | openssl dgst -sha256 -mac HMAC -macopt hexkey:$k2 -binary > r_tag2.bin
if cmp -s r_tag.bin r_tag2.bin; then
    echo "tag is okay"
    openssl enc -d -aes-128-cbc -K $k1 -iv $(xxd -p r_iv.bin) -in r_ciphertext.bin -out $out
else
    echo "tag is wrong"
fi

# remove the temporary files
rm r_ephpubkey.pem r_iv.bin r_ciphertext.bin r_tag.bin r_tag2.bin r_common.bin r_hash.bin
