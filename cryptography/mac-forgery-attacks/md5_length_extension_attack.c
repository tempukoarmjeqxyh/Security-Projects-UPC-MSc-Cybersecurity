#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <openssl/md5.h>

MD5_LONG gethexword32(const char *hexstr) {
    unsigned char bytes[4];
    for (int i = 0; i < 4; i++) {
        char buf[3] = { hexstr[2 * i], hexstr[2 * i + 1], '\0' };
        bytes[i] = (unsigned char)strtol(buf, NULL, 16);
    }
    return ((MD5_LONG)bytes[0])| ((MD5_LONG)bytes[1] << 8)| ((MD5_LONG)bytes[2] << 16)| ((MD5_LONG)bytes[3] << 24);
}

void set_ctx(MD5_CTX *pctx, const char *digest, uint64_t nblocks) {
    pctx->A = gethexword32(digest);
    pctx->B = gethexword32(digest + 8);
    pctx->C = gethexword32(digest + 16);
    pctx->D = gethexword32(digest + 24);

    uint64_t nbits = nblocks << 9;
    pctx->Nh = (MD5_LONG)(nbits >> 32);
    pctx->Nl = (MD5_LONG)(nbits & 0xFFFFFFFFul);

    pctx->num = 0;
    memset(pctx->data, 0, sizeof(pctx->data));
}


unsigned char *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "cannot open %s\n", path);
        exit(1);
    }
    fseek(f, 0, SEEK_END);
    *len = ftell(f);
    fseek(f, 0, SEEK_SET);
    unsigned char *buf = malloc(*len);
    fread(buf, 1, *len, f);
    fclose(f);
    return buf;
}

int main(int argc, char **argv) {

    if (argc < 2) {
        fprintf(stderr, "usage: %s key length & data injection\n", argv[0]);
        return 1;
    }

    size_t key_len = (size_t)atoi(argv[1]);
    //if no data is given while running the program, use the data below
    const char *new_data = argc > 2 ? argv[2] : "secret data injection 123";

    //load the mess1 and size
    size_t len_mess1;
    unsigned char *mess1 = read_file("mess1.dat", &len_mess1);

    //load tag1 and the size
    size_t tag1_len;
    char *tag1_hex = (char *)read_file("tag1.dat", &tag1_len);

    if (tag1_len < 32) {
        fprintf(stderr, "tag1.dat must contain >= 32 hex chars, got %zu bytes\n", tag1_len);
        return 1;
    }

    //compute the original total length
    size_t total_orig_len = key_len + len_mess1;

    //reconstructing the padding for md5
    size_t zeros = 64 - ((total_orig_len + 9) % 64);
    size_t pad_len = 1 + zeros + 8;
    unsigned char *padding = malloc(pad_len);
    size_t off = 0;
    padding[off++] = 0x80;
    memset(padding + off, 0, zeros);
    off += zeros;
    uint64_t total_bits = total_orig_len * 8;
    for (int i = 0; i < 8; i++)
        padding[off++] = (total_bits >> (i * 8)) & 0xFF;

    //compute the number of blocks that is already processed
    uint64_t nblocks = (total_orig_len + pad_len) / 64;

    //resume the hashing from the forged state
    MD5_CTX ctx;
    MD5_Init(&ctx);
    set_ctx(&ctx, tag1_hex, nblocks);
    MD5_Update(&ctx, new_data, strlen(new_data));

    unsigned char forged_tag[16];
    MD5_Final(forged_tag, &ctx);

    //write out the forgery.dat that the victim will compute
    FILE *out = fopen("forgery.dat", "wb");
    fwrite(mess1, 1, len_mess1, out);
    fwrite(padding, 1, pad_len, out);
    fwrite(new_data, 1, strlen(new_data), out);
    fclose(out);


    FILE *tagf = fopen("forged_tag.dat", "w");
    for (int i = 0; i < 16; i++) {
        fprintf(tagf, "%02x", forged_tag[i]);
    }
    fprintf(tagf, "\n");

    fclose(tagf);

    printf("Forged tag: ");
    for (int i = 0; i < 16; i++) {
        printf("%02x", forged_tag[i]);
    }
    printf("\n");

    printf("Wrote forgery.dat (%zu bytes)\n", len_mess1 + pad_len + strlen(new_data));

    return 0;
}