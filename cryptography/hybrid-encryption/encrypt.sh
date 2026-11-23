#!/bin/bash
# How to use: ./encrypt.sh param.pem alice_pubkey.pem msg.txt c.txt

param=$1
pubkey=$2
msg=$3
out=$4

# ephemeral key and common secret
openssl genpkey -paramfile $param -out ephpkey.pem
openssl pkey -in ephpkey.pem -pubout -out ephpubkey.pem
openssl pkeyutl -inkey ephpkey.pem -peerkey $pubkey -derive -out common.bin

# k1 and k2
openssl dgst -sha256 -binary common.bin > hash.bin
k1=$(head -c 16 hash.bin | xxd -p)
k2=$(tail -c 16 hash.bin | xxd -p)

# iv and aes-128-cbc
openssl rand 16 > iv.bin
iv=$(xxd -p iv.bin)
openssl enc -aes-128-cbc -K $k1 -iv $iv -in $msg -out ciphertext.bin

# hmac tag over iv and ciphertext
cat iv.bin ciphertext.bin | openssl dgst -sha256 -mac HMAC -macopt hexkey:$k2 -binary > tag.bin

# packing it into 1 file
cat ephpubkey.pem > $out
echo "-----BEGIN AES-128-CBC IV-----" >> $out
openssl enc -a -in iv.bin >> $out
echo "-----END AES-128-CBC IV-----" >> $out
echo "-----BEGIN AES-128-CBC CIPHERTEXT-----" >> $out
openssl enc -a -in ciphertext.bin >> $out
echo "-----END AES-128-CBC CIPHERTEXT-----" >> $out
echo "-----BEGIN SHA256-HMAC TAG-----" >> $out
openssl enc -a -in tag.bin >> $out
echo "-----END SHA256-HMAC TAG-----" >> $out

# remove the temporary files
rm ephpkey.pem ephpubkey.pem common.bin hash.bin iv.bin ciphertext.bin tag.bin
