// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host unit test for DarwinBoot per-device identity (DRID v2, SHA-256, CRC-32,
// Adler-32, FDT serial extraction, ADT property upsert, CHRP NVRAM MLB/ROM).
// Build: clang -Wall -Wextra -Werror -fsanitize=address,undefined Test/test_identity.c -o /tmp/test_identity
#define DARWIN_IDENTITY_HOST_TEST 1
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

#include "../DarwinBootPkg/Driver/DarwinIdentity.h"

static void test_nist_sha256_and_checksums(void) {
    // IEEE 802.3 CRC-32 authoritative check value: "123456789" -> 0xCBF43926
    assert(DarwinIdCrc32((const uint8_t *)"123456789", 9) == 0xCBF43926U);
    // RFC 1950 Adler-32 authoritative check value: "Wikipedia" -> 0x11E60398
    assert(DarwinIdAdler32((const uint8_t *)"Wikipedia", 9) == 0x11E60398U);

    // FIPS 180-4 SHA-256 vectors:
    // 1. "" -> e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    static const uint8_t kShaEmpty[32] = {
        0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,
        0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55
    };
    // 2. "abc" -> ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    static const uint8_t kShaAbc[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    // 3. 56-byte message (crosses padding boundary): "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    static const uint8_t kSha56[32] = {
        0x24,0x8d,0x6a,0x61,0xd2,0x06,0x38,0xb8,0xe5,0xc0,0x26,0x93,0x0c,0x3e,0x60,0x39,
        0xa3,0x3c,0xe4,0x59,0x64,0xff,0x21,0x67,0xf6,0xec,0xed,0xd4,0x19,0xdb,0x06,0xc1
    };
    uint8_t out[32];
    DarwinIdSha256Two((const uint8_t *)"", 0, (const uint8_t *)"", 0, out);
    assert(memcmp(out, kShaEmpty, 32) == 0);
    DarwinIdSha256Two((const uint8_t *)"a", 1, (const uint8_t *)"bc", 2, out);
    assert(memcmp(out, kShaAbc, 32) == 0);
    const char *m56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    DarwinIdSha256Two((const uint8_t *)m56, 20, (const uint8_t *)(m56 + 20), 36, out);
    assert(memcmp(out, kSha56, 32) == 0);
}

static void test_drid_v2_pack_parse_and_derivation(void) {
    DARWIN_DEVICE_IDENTITY id1, id1b, id2, parsed;
    assert(DarwinIdentityFromSeed((const uint8_t *)"a1b2c3d4", 8, &id1));
    assert(DarwinIdentityFromSeed((const uint8_t *)"a1b2c3d4", 8, &id1b));
    assert(DarwinIdentityFromSeed((const uint8_t *)"a1b2c3d5", 8, &id2));
    // Determinism & uniqueness
    assert(memcmp(&id1, &id1b, sizeof(id1)) == 0);
    assert(memcmp(id1.Ecid, id2.Ecid, DARWIN_ECID_LEN) != 0);
    assert(memcmp(id1.Mac, id2.Mac, DARWIN_ROM_LEN) != 0);
    assert(strcmp(id1.Serial, id2.Serial) != 0);
    assert(strcmp(id1.Mlb, id2.Mlb) != 0);
    // Locally administered unicast MAC invariant
    assert((id1.Mac[0] & 0x03U) == 0x02U);
    assert((id2.Mac[0] & 0x03U) == 0x02U);

    // Pack / parse round-trip
    uint8_t bin[DARWIN_IDENTITY_V2_BYTES];
    assert(DarwinIdentityPack(&id1, bin));
    assert(DarwinIdentityParse(bin, sizeof(bin), &parsed) == NULL);
    assert(parsed.Present);
    assert(memcmp(parsed.Ecid, id1.Ecid, DARWIN_ECID_LEN) == 0);
    assert(memcmp(parsed.Mac, id1.Mac, DARWIN_ROM_LEN) == 0);
    assert(strcmp(parsed.Serial, id1.Serial) == 0);
    assert(strcmp(parsed.Mlb, id1.Mlb) == 0);

    // Malformed / corrupted rejection
    uint8_t bad[DARWIN_IDENTITY_V2_BYTES];
    memcpy(bad, bin, sizeof(bad));
    bad[10] ^= 0x01;
    assert(DarwinIdentityParse(bad, sizeof(bad), &parsed) != NULL); // CRC mismatch
    assert(DarwinIdentityParse(bin, 63, &parsed) != NULL);          // truncated
    memset(bad, 0xFF, sizeof(bad));
    assert(DarwinIdentityParse(bad, sizeof(bad), &parsed) != NULL); // all 0xFF
    // Bad multicast MAC with valid CRC
    memcpy(bad, bin, sizeof(bad));
    bad[16] |= 0x01;
    DarwinIdPutLe32(bad + 60, DarwinIdCrc32(bad, 60));
    assert(DarwinIdentityParse(bad, sizeof(bad), &parsed) != NULL);
    // Lowercase serial with valid CRC
    memcpy(bad, bin, sizeof(bad));
    bad[28] = 'a';
    DarwinIdPutLe32(bad + 60, DarwinIdCrc32(bad, 60));
    assert(DarwinIdentityParse(bad, sizeof(bad), &parsed) != NULL);
    // Non-zero reserved byte with valid CRC
    memcpy(bad, bin, sizeof(bad));
    bad[22] = 1;
    DarwinIdPutLe32(bad + 60, DarwinIdCrc32(bad, 60));
    assert(DarwinIdentityParse(bad, sizeof(bad), &parsed) != NULL);
}

static size_t append_be32(uint8_t *buf, size_t off, uint32_t v) {
    DarwinIdPutBe32(buf + off, v);
    return off + 4;
}

static void test_fdt_serial_extraction(void) {
    // Build a valid minimal FDT v17 with /chosen/bootargs containing androidboot.serialno=8f3a91c2
    uint8_t fdt[512];
    memset(fdt, 0, sizeof(fdt));
    const char *strs = "bootargs\0serial-number\0";
    size_t strs_len = 23;
    const char *ba = "console=ttyMSM0 androidboot.serialno=8f3a91c2 androidboot.hardware=qcom";
    size_t ba_len = strlen(ba) + 1;

    size_t so = 40;
    size_t p = so;
    p = append_be32(fdt, p, 1); p += 4; // FDT_BEGIN_NODE ""
    p = append_be32(fdt, p, 1); memcpy(fdt + p, "chosen", 7); p += 8; // FDT_BEGIN_NODE "chosen"
    p = append_be32(fdt, p, 3); // FDT_PROP bootargs
    p = append_be32(fdt, p, (uint32_t)ba_len);
    p = append_be32(fdt, p, 0); // name offset 0 ("bootargs")
    memcpy(fdt + p, ba, ba_len);
    p += (ba_len + 3) & ~3U;
    p = append_be32(fdt, p, 2); // END chosen
    p = append_be32(fdt, p, 2); // END root
    p = append_be32(fdt, p, 9); // FDT_END
    size_t struct_size = p - so;
    size_t strings_off = p;
    memcpy(fdt + strings_off, strs, strs_len);
    size_t total = strings_off + strs_len;

    DarwinIdPutBe32(fdt + 0, 0xD00DFEEDU);
    DarwinIdPutBe32(fdt + 4, (uint32_t)total);
    DarwinIdPutBe32(fdt + 8, (uint32_t)so);
    DarwinIdPutBe32(fdt + 12, (uint32_t)strings_off);
    DarwinIdPutBe32(fdt + 20, 17);
    DarwinIdPutBe32(fdt + 24, 16);
    DarwinIdPutBe32(fdt + 32, (uint32_t)strs_len);
    DarwinIdPutBe32(fdt + 36, (uint32_t)struct_size);

    char serial[64] = {0};
    size_t slen = 0;
    assert(DarwinFdtExtractSerial(fdt, sizeof(fdt), serial, sizeof(serial), &slen));
    assert(slen == 8 && strcmp(serial, "8f3a91c2") == 0);

    // Reject placeholder serials
    assert(!DarwinIdSerialValid("00000000", 8));
    assert(!DarwinIdSerialValid("unknown", 7));
    assert(!DarwinIdSerialValid("0123456789", 10));
    assert(!DarwinIdSerialValid("abc", 3));
}

// Mirror of XNU IONVRAMCHRPHandler::unescapeBytesToData for independent verification.
static size_t xnu_chrp_unescape(const uint8_t *in, size_t len, uint8_t *out, size_t cap) {
    size_t r = 0, w = 0;
    while (r < len) {
        uint8_t b = in[r++];
        if (b == 0xFF) {
            assert(r < len);
            uint8_t ctrl = in[r++];
            assert(ctrl != 0);
            size_t cnt = ctrl & 0x7F;
            uint8_t fill = (ctrl & 0x80) ? 0xFF : 0x00;
            assert(w + cnt <= cap);
            memset(out + w, fill, cnt);
            w += cnt;
        } else {
            assert(w < cap);
            out[w++] = b;
        }
    }
    return w;
}

static void build_chrp_header(uint8_t out[16], const char *name, uint16_t len_bytes) {
    memset(out, 0, 16);
    out[0] = 0x70;
    DarwinIdPutLe16(out + 2, (uint16_t)(len_bytes / 16));
    memcpy(out + 4, name, strlen(name));
    unsigned sum = 0;
    for (int i = 0; i < 16; i++) sum += out[i];
    while (sum > 255) sum = (sum & 255) + (sum >> 8);
    out[1] = (uint8_t)sum;
}

static void test_chrp_nvram_and_adt_apply(void) {
    // 1. Build UniXNU devicetree.py-identical 8192-byte CHRP NVRAM image
    uint8_t nv[8192];
    memset(nv, 0, sizeof(nv));
    build_chrp_header(nv, "nvram", 32);
    build_chrp_header(nv + 32, "common", 16 + 2048);
    build_chrp_header(nv + 32 + 16 + 2048, "free", 8192 - (32 + 16 + 2048));
    DarwinIdPutLe32(nv + 16, DarwinIdAdler32(nv + 20, sizeof(nv) - 20));

    // Test ROM containing 0x00 runs and 0xFF runs (hardest escaping edge case!)
    const uint8_t tricky_mac[6] = { 0x02, 0x00, 0x00, 0xFF, 0xFF, 0xA5 };
    const char *mlb = "C02A1B2C3D4E5F6G7";
    assert(DarwinNvramChrpSetVar(nv, sizeof(nv), "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:MLB",
                                 (const uint8_t *)mlb, 17));
    assert(DarwinNvramChrpSetVar(nv, sizeof(nv), "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:ROM",
                                 tricky_mac, 6));
    // Verify Adler-32 matches XNU's panic check
    assert(DarwinIdLe32(nv + 16) == DarwinIdAdler32(nv + 20, sizeof(nv) - 20));

    // Verify independent unescape of ROM from common partition
    const uint8_t *com = nv + 48;
    const char *e1 = (const char *)com;
    assert(strcmp(e1, "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:MLB=C02A1B2C3D4E5F6G7") == 0);
    const uint8_t *e2 = com + strlen(e1) + 1;
    const char *rom_prefix = "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:ROM=";
    assert(memcmp(e2, rom_prefix, strlen(rom_prefix)) == 0);
    const uint8_t *rom_esc = e2 + strlen(rom_prefix);
    size_t rom_esc_len = strlen((const char *)rom_esc);
    uint8_t decoded_mac[16];
    size_t dec_len = xnu_chrp_unescape(rom_esc, rom_esc_len, decoded_mac, sizeof(decoded_mac));
    assert(dec_len == 6 && memcmp(decoded_mac, tricky_mac, 6) == 0);

    // Replace existing ROM with a new MAC and verify update-in-place
    const uint8_t mac2[6] = { 0x06, 0x11, 0x22, 0x33, 0x44, 0x55 };
    assert(DarwinNvramChrpSetVar(nv, sizeof(nv), "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:ROM", mac2, 6));
    assert(DarwinIdLe32(nv + 16) == DarwinIdAdler32(nv + 20, sizeof(nv) - 20));

    // 2. Build a minimal valid ADT (root -> chosen with unique-chip-id + nvram-proxy-data)
    uint8_t adt[12000];
    memset(adt, 0, sizeof(adt));
    size_t pos = 0;
    // Root: 1 prop ("model"), 1 child ("chosen")
    DarwinIdPutLe32(adt + 0, 1);
    DarwinIdPutLe32(adt + 4, 1);
    pos = 8;
    memcpy(adt + pos, "model", 5); DarwinIdPutLe32(adt + pos + 32, 9); memcpy(adt + pos + 36, "Mac17,11", 9);
    pos += 36 + 12;
    // Chosen: 3 props ("name", "unique-chip-id", "nvram-proxy-data"), 0 children
    DarwinIdPutLe32(adt + pos, 3);
    DarwinIdPutLe32(adt + pos + 4, 0);
    pos += 8;
    memcpy(adt + pos, "name", 4); DarwinIdPutLe32(adt + pos + 32, 7); memcpy(adt + pos + 36, "chosen", 7);
    pos += 36 + 8;
    uint8_t old_ecid[8] = { 1, 0, 0x15, 0x25, 0x05, 0x06, 0, 0 };
    memcpy(adt + pos, "unique-chip-id", 14); DarwinIdPutLe32(adt + pos + 32, 8); memcpy(adt + pos + 36, old_ecid, 8);
    pos += 36 + 8;
    // Fresh empty NVRAM
    memset(nv, 0, sizeof(nv));
    build_chrp_header(nv, "nvram", 32);
    build_chrp_header(nv + 32, "common", 16 + 2048);
    build_chrp_header(nv + 32 + 16 + 2048, "free", 8192 - (32 + 16 + 2048));
    DarwinIdPutLe32(nv + 16, DarwinIdAdler32(nv + 20, sizeof(nv) - 20));
    memcpy(adt + pos, "nvram-proxy-data", 16); DarwinIdPutLe32(adt + pos + 32, sizeof(nv)); memcpy(adt + pos + 36, nv, sizeof(nv));
    pos += 36 + sizeof(nv);

    DARWIN_DEVICE_IDENTITY id;
    assert(DarwinIdentityFromSeed((const uint8_t *)"OPD2515-TEST-UNIT", 17, &id));
    size_t adt_len = pos;
    BOOLEAN nv_ok = FALSE, root_ok = FALSE;
    assert(DarwinIdentityApplyToAdt(adt, &adt_len, sizeof(adt), &id, "FDT-serial", &nv_ok, &root_ok));
    assert(nv_ok && root_ok);

    // Verify ADT root properties & chosen unique-chip-id / mac-address-wifi0 / source & NVRAM Adler-32
    size_t vlen = 0;
    uint8_t *ser = DarwinAdtFindNodeProp(adt, adt_len, 0, "serial-number", &vlen);
    assert(ser && vlen == DARWIN_SERIAL_LEN + 1 && strcmp((char *)ser, id.Serial) == 0);
    uint8_t *mlbp = DarwinAdtFindNodeProp(adt, adt_len, 0, "mlb-serial-number", &vlen);
    assert(mlbp && vlen == DARWIN_MLB_LEN + 1 && strcmp((char *)mlbp, id.Mlb) == 0);
    size_t chosen_off = 0;
    assert(DarwinAdtFindChosenNode(adt, adt_len, &chosen_off));
    uint8_t *ecidp = DarwinAdtFindNodeProp(adt, adt_len, chosen_off, "unique-chip-id", &vlen);
    assert(ecidp && vlen == 8 && memcmp(ecidp, id.Ecid, 8) == 0);
    uint8_t *wifimac = DarwinAdtFindNodeProp(adt, adt_len, chosen_off, "mac-address-wifi0", &vlen);
    assert(wifimac && vlen == 6 && memcmp(wifimac, id.Mac, 6) == 0);
    uint8_t *srcp = DarwinAdtFindNodeProp(adt, adt_len, chosen_off, "darwinboot-identity-source", &vlen);
    assert(srcp && strcmp((char *)srcp, "FDT-serial") == 0);
    uint8_t *nvp = DarwinAdtFindNodeProp(adt, adt_len, chosen_off, "nvram-proxy-data", &vlen);
    assert(nvp && vlen == sizeof(nv));
    assert(DarwinIdLe32(nvp + 16) == DarwinIdAdler32(nvp + 20, vlen - 20));
    // Verify entire ADT still walks cleanly to exact end
    size_t walk = 0;
    assert(DarwinAdtSkipNode(adt, adt_len, &walk, 0) && walk == adt_len);
}

int main(void) {
    test_nist_sha256_and_checksums();
    test_drid_v2_pack_parse_and_derivation();
    test_fdt_serial_extraction();
    test_chrp_nvram_and_adt_apply();
    printf("PASS: test_identity (SHA-256 NIST + CRC32 + Adler32 + DRID v2 + FDT serial + ADT upsert + CHRP NVRAM ASan+UBSan 100%% OK)\n");
    return 0;
}
