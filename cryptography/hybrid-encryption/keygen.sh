#!/bin/bash
# How to use: ./keygen.sh alice

name=$1

# parameters: p 2048 bit, q 256 bit and g
openssl genpkey -genparam -algorithm dhx -pkeyopt dh_rfc5114:3 -out param.pem

# keypair
openssl genpkey -paramfile param.pem -out ${name}_pkey.pem

# public key
openssl pkey -in ${name}_pkey.pem -pubout -out ${name}_pubkey.pem
