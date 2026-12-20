// SPDX-License-Identifier: BSD-2-Clause-Patent
// Per-device macOS identity (ECID, ROM/MAC, Serial, MLB) for DarwinBoot.
//
// Format of EFI\UniXNU\IDENTITY.BIN (DRID v2, 64 bytes, compatible with
// OnePlus Pad 2 Pro's DRID v2 record):
//   offset  bytes  field
//        0      4  magic "DRID"
//        4      2  version (u16 LE): 2
//        6      2  reserved (0)
//        8      8  ECID -> /chosen/unique-chip-id (u64 LE, non-zero)
//       16      6  ROM / MAC (unicast, non-zero) -> NVRAM ROM
//       22      6  reserved (0)
//       28     10  Serial (10 uppercase ASCII alnum) -> /serial-number
//       38     17  MLB (17 uppercase ASCII alnum) -> /mlb-serial-number & NVRAM MLB
//       55      5  reserved (0)
//       60      4  IEEE 802.3 CRC-32 of bytes 0..59 (u32 LE)
//
// Also implements:
//   - FIPS 180-4 SHA-256 deterministic derivation from hardware FDT serialno
//     or ARMv8 RNDR entropy (so community images work out-of-the-box with zero
//     manual setup and never collide across tablets).
//   - ADT root & /chosen property upsert.
//   - XNU CHRP V1/V2 NVRAM (/chosen/nvram-proxy-data) variable upsert with
//     exact IONVRAMCHRPHandler 0xFF run-length escaping and Adler-32 update.
#ifndef DARWINBOOT_IDENTITY_H
#define DARWINBOOT_IDENTITY_H

#ifdef DARWIN_IDENTITY_HOST_TEST
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t  UINT8;
typedef uint16_t UINT16;
typedef uint32_t UINT32;
typedef uint64_t UINT64;
typedef size_t   UINTN;
typedef char     CHAR8;
typedef bool     BOOLEAN;
typedef void     VOID;
#ifndef TRUE
#define TRUE true
#endif
#ifndef FALSE
#define FALSE false
#endif
#ifndef STATIC
#define STATIC static
#endif
#ifndef CONST
#define CONST const
#endif
static inline int CompareMem (const void *a, const void *b, size_t n) { return memcmp (a, b, n); }
static inline void *CopyMem (void *dst, const void *src, size_t n) { return memmove (dst, src, n); }
static inline void *ZeroMem (void *dst, size_t n) { return memset (dst, 0, n); }
static inline void *SetMem (void *dst, size_t n, uint8_t v) { return memset (dst, v, n); }
static inline uint32_t ReadUnaligned32 (const uint32_t *p) { uint32_t v; memcpy (&v, p, 4); return v; }
static inline void WriteUnaligned32 (uint32_t *p, uint32_t v) { memcpy (p, &v, 4); }
#endif

#define DARWIN_IDENTITY_V2_BYTES  64U
#define DARWIN_IDENTITY_VERSION   2U
#define DARWIN_ECID_LEN           8U
#define DARWIN_ROM_LEN            6U
#define DARWIN_SERIAL_LEN         10U
#define DARWIN_MLB_LEN            17U
#define DARWIN_ADT_IDENTITY_PAD   1024U

typedef struct {
  BOOLEAN  Present;
  UINT8    Ecid[DARWIN_ECID_LEN];
  UINT8    Mac[DARWIN_ROM_LEN];
  CHAR8    Serial[DARWIN_SERIAL_LEN + 1U];
  CHAR8    Mlb[DARWIN_MLB_LEN + 1U];
} DARWIN_DEVICE_IDENTITY;

STATIC
UINT16
DarwinIdLe16 (CONST UINT8 *P)
{
  return (UINT16)P[0] | ((UINT16)P[1] << 8);
}

STATIC
UINT32
DarwinIdLe32 (CONST UINT8 *P)
{
  return (UINT32)P[0] | ((UINT32)P[1] << 8) | ((UINT32)P[2] << 16) | ((UINT32)P[3] << 24);
}

STATIC
UINT32
DarwinIdBe32 (CONST UINT8 *P)
{
  return ((UINT32)P[0] << 24) | ((UINT32)P[1] << 16) | ((UINT32)P[2] << 8) | (UINT32)P[3];
}

STATIC
VOID
DarwinIdPutLe16 (UINT8 *P, UINT16 V)
{
  P[0] = (UINT8)V;
  P[1] = (UINT8)(V >> 8);
}

STATIC
VOID
DarwinIdPutLe32 (UINT8 *P, UINT32 V)
{
  P[0] = (UINT8)V;
  P[1] = (UINT8)(V >> 8);
  P[2] = (UINT8)(V >> 16);
  P[3] = (UINT8)(V >> 24);
}

STATIC
VOID
DarwinIdPutBe32 (UINT8 *P, UINT32 V)
{
  P[0] = (UINT8)(V >> 24);
  P[1] = (UINT8)(V >> 16);
  P[2] = (UINT8)(V >> 8);
  P[3] = (UINT8)V;
}

STATIC
BOOLEAN
DarwinIdIsZero (CONST UINT8 *P, UINTN Len)
{
  UINTN  I;

  for (I = 0; I < Len; I++) {
    if (P[I] != 0) { return FALSE; }
  }
  return TRUE;
}

STATIC
BOOLEAN
DarwinIdIsUpperAlnum (UINT8 B)
{
  return ((B >= '0') && (B <= '9')) || ((B >= 'A') && (B <= 'Z'));
}

STATIC
UINT32
DarwinIdCrc32 (CONST UINT8 *Data, UINTN Len)
{
  UINT32  C = 0xFFFFFFFFU;
  UINTN   I;
  UINTN   Bit;

  for (I = 0; I < Len; I++) {
    C ^= Data[I];
    for (Bit = 0; Bit < 8U; Bit++) {
      C = (C >> 1) ^ (0xEDB88320U & (0U - (C & 1U)));
    }
  }
  return ~C;
}

STATIC
UINT32
DarwinIdAdler32 (CONST UINT8 *Data, UINTN Len)
{
  UINT32  Low = 1U;
  UINT32  High = 0U;
  UINTN   I;

  for (I = 0; I < Len; I++) {
    if ((I % 5000U) == 0U) {
      Low %= 65521U;
      High %= 65521U;
    }
    Low += Data[I];
    High += Low;
  }
  Low %= 65521U;
  High %= 65521U;
  return (High << 16) | Low;
}

STATIC
UINT32
DarwinShaRotr (UINT32 X, UINT32 N)
{
  return (X >> N) | (X << (32U - N));
}

STATIC
VOID
DarwinSha256Block (UINT32 H[8], CONST UINT8 Block[64])
{
  STATIC CONST UINT32  K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
  };
  UINT32  W[64];
  UINT32  A, B, C, D, E, F, G, Hv;
  UINTN   I;

  for (I = 0; I < 16U; I++) {
    W[I] = DarwinIdBe32 (Block + I * 4U);
  }
  for (I = 16U; I < 64U; I++) {
    UINT32  S0 = DarwinShaRotr (W[I - 15U], 7U) ^ DarwinShaRotr (W[I - 15U], 18U) ^ (W[I - 15U] >> 3);
    UINT32  S1 = DarwinShaRotr (W[I - 2U], 17U) ^ DarwinShaRotr (W[I - 2U], 19U) ^ (W[I - 2U] >> 10);
    W[I] = W[I - 16U] + S0 + W[I - 7U] + S1;
  }
  A = H[0]; B = H[1]; C = H[2]; D = H[3];
  E = H[4]; F = H[5]; G = H[6]; Hv = H[7];
  for (I = 0; I < 64U; I++) {
    UINT32  S1 = DarwinShaRotr (E, 6U) ^ DarwinShaRotr (E, 11U) ^ DarwinShaRotr (E, 25U);
    UINT32  Ch = (E & F) ^ ((~E) & G);
    UINT32  T1 = Hv + S1 + Ch + K[I] + W[I];
    UINT32  S0 = DarwinShaRotr (A, 2U) ^ DarwinShaRotr (A, 13U) ^ DarwinShaRotr (A, 22U);
    UINT32  Maj = (A & B) ^ (A & C) ^ (B & C);
    UINT32  T2 = S0 + Maj;
    Hv = G; G = F; F = E; E = D + T1;
    D = C; C = B; B = A; A = T1 + T2;
  }
  H[0] += A; H[1] += B; H[2] += C; H[3] += D;
  H[4] += E; H[5] += F; H[6] += G; H[7] += Hv;
}

STATIC
VOID
DarwinIdSha256Two (CONST UINT8 *A, UINTN ALen, CONST UINT8 *B, UINTN BLen, UINT8 Out[32])
{
  UINT32  H[8] = {
    0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
    0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
  };
  UINT8   Buf[64];
  UINTN   Used = 0U;
  UINTN   I;
  UINT64  TotalBits = ((UINT64)ALen + (UINT64)BLen) * 8ULL;

  for (I = 0; I < ALen; I++) {
    Buf[Used++] = A[I];
    if (Used == 64U) { DarwinSha256Block (H, Buf); Used = 0U; }
  }
  for (I = 0; I < BLen; I++) {
    Buf[Used++] = B[I];
    if (Used == 64U) { DarwinSha256Block (H, Buf); Used = 0U; }
  }
  Buf[Used++] = 0x80U;
  if (Used > 56U) {
    ZeroMem (Buf + Used, 64U - Used);
    DarwinSha256Block (H, Buf);
    Used = 0U;
  }
  ZeroMem (Buf + Used, 56U - Used);
  DarwinIdPutBe32 (Buf + 56U, (UINT32)(TotalBits >> 32));
  DarwinIdPutBe32 (Buf + 60U, (UINT32)TotalBits);
  DarwinSha256Block (H, Buf);
  for (I = 0; I < 8U; I++) {
    DarwinIdPutBe32 (Out + I * 4U, H[I]);
  }
}

STATIC
CONST CHAR8 *
DarwinIdentityParse (CONST UINT8 *Data, UINTN Bytes, DARWIN_DEVICE_IDENTITY *Out)
{
  UINTN  I;

  ZeroMem (Out, sizeof (*Out));
  if ((Data == NULL) || (Bytes != DARWIN_IDENTITY_V2_BYTES)) { return "size"; }
  if ((CompareMem (Data, "DRID", 4U) != 0) ||
      (DarwinIdLe16 (Data + 4U) != DARWIN_IDENTITY_VERSION) ||
      (Data[6] != 0) || (Data[7] != 0)) {
    return "format";
  }
  if (DarwinIdCrc32 (Data, DARWIN_IDENTITY_V2_BYTES - 4U) != DarwinIdLe32 (Data + DARWIN_IDENTITY_V2_BYTES - 4U)) {
    return "checksum";
  }
  if (!DarwinIdIsZero (Data + 22U, 6U) || !DarwinIdIsZero (Data + 55U, 5U)) {
    return "reserved";
  }
  if (DarwinIdIsZero (Data + 8U, DARWIN_ECID_LEN)) { return "ECID"; }
  if (((Data[16] & 1U) != 0U) || DarwinIdIsZero (Data + 16U, DARWIN_ROM_LEN)) { return "MAC"; }
  for (I = 0; I < DARWIN_SERIAL_LEN; I++) {
    if (!DarwinIdIsUpperAlnum (Data[28U + I])) { return "serial"; }
  }
  for (I = 0; I < DARWIN_MLB_LEN; I++) {
    if (!DarwinIdIsUpperAlnum (Data[38U + I])) { return "MLB"; }
  }
  CopyMem (Out->Ecid, Data + 8U, DARWIN_ECID_LEN);
  CopyMem (Out->Mac, Data + 16U, DARWIN_ROM_LEN);
  CopyMem (Out->Serial, Data + 28U, DARWIN_SERIAL_LEN);
  CopyMem (Out->Mlb, Data + 38U, DARWIN_MLB_LEN);
  Out->Serial[DARWIN_SERIAL_LEN] = '\0';
  Out->Mlb[DARWIN_MLB_LEN] = '\0';
  Out->Present = TRUE;
  return NULL;
}

STATIC
BOOLEAN
DarwinIdentityPack (CONST DARWIN_DEVICE_IDENTITY *In, UINT8 Out[DARWIN_IDENTITY_V2_BYTES])
{
  UINTN  I;

  if ((In == NULL) || !In->Present || (Out == NULL)) { return FALSE; }
  if (DarwinIdIsZero (In->Ecid, DARWIN_ECID_LEN)) { return FALSE; }
  if (((In->Mac[0] & 1U) != 0U) || DarwinIdIsZero (In->Mac, DARWIN_ROM_LEN)) { return FALSE; }
  for (I = 0; I < DARWIN_SERIAL_LEN; I++) {
    if (!DarwinIdIsUpperAlnum ((UINT8)In->Serial[I])) { return FALSE; }
  }
  for (I = 0; I < DARWIN_MLB_LEN; I++) {
    if (!DarwinIdIsUpperAlnum ((UINT8)In->Mlb[I])) { return FALSE; }
  }
  ZeroMem (Out, DARWIN_IDENTITY_V2_BYTES);
  CopyMem (Out, "DRID", 4U);
  DarwinIdPutLe16 (Out + 4U, DARWIN_IDENTITY_VERSION);
  CopyMem (Out + 8U, In->Ecid, DARWIN_ECID_LEN);
  CopyMem (Out + 16U, In->Mac, DARWIN_ROM_LEN);
  CopyMem (Out + 28U, In->Serial, DARWIN_SERIAL_LEN);
  CopyMem (Out + 38U, In->Mlb, DARWIN_MLB_LEN);
  DarwinIdPutLe32 (Out + 60U, DarwinIdCrc32 (Out, 60U));
  return TRUE;
}

// Deterministically derive a valid DRID v2 identity from arbitrary non-empty seed bytes
// (e.g. factory Qualcomm SoC serialno or RNDR hardware entropy).
STATIC
BOOLEAN
DarwinIdentityFromSeed (CONST UINT8 *Seed, UINTN SeedLen, DARWIN_DEVICE_IDENTITY *Out)
{
  STATIC CONST CHAR8  kDom0[] = "unixnu-darwin-identity-v2:";
  STATIC CONST CHAR8  kDom1[] = "unixnu-darwin-identity-v2-ext:";
  STATIC CONST CHAR8  kAlpha[33] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  UINT8               H0[32];
  UINT8               H1[32];
  UINTN               I;

  if ((Seed == NULL) || (SeedLen == 0U) || (Out == NULL)) { return FALSE; }
  ZeroMem (Out, sizeof (*Out));
  DarwinIdSha256Two ((CONST UINT8 *)kDom0, sizeof (kDom0) - 1U, Seed, SeedLen, H0);
  DarwinIdSha256Two ((CONST UINT8 *)kDom1, sizeof (kDom1) - 1U, Seed, SeedLen, H1);
  CopyMem (Out->Ecid, H0, DARWIN_ECID_LEN);
  if (DarwinIdIsZero (Out->Ecid, DARWIN_ECID_LEN)) { Out->Ecid[0] = 1U; }
  CopyMem (Out->Mac, H0 + 8U, DARWIN_ROM_LEN);
  // Locally administered, unicast MAC (bit 0 = 0, bit 1 = 1 -> guaranteed non-zero).
  Out->Mac[0] = (UINT8)((Out->Mac[0] & 0xFEU) | 0x02U);
  for (I = 0; I < DARWIN_SERIAL_LEN; I++) {
    Out->Serial[I] = kAlpha[H0[14U + I] & 31U];
  }
  Out->Serial[DARWIN_SERIAL_LEN] = '\0';
  for (I = 0; I < DARWIN_MLB_LEN; I++) {
    Out->Mlb[I] = kAlpha[H1[I] & 31U];
  }
  Out->Mlb[DARWIN_MLB_LEN] = '\0';
  Out->Present = TRUE;
  return TRUE;
}

STATIC
BOOLEAN
DarwinIdSerialValid (CONST CHAR8 *S, UINTN Len)
{
  UINTN    I;
  BOOLEAN  AllSame = TRUE;

  if ((S == NULL) || (Len < 4U) || (Len > 63U)) { return FALSE; }
  for (I = 0; I < Len; I++) {
    UINT8  C = (UINT8)S[I];
    if ((C < 0x21U) || (C > 0x7EU)) { return FALSE; }
    if (S[I] != S[0]) { AllSame = FALSE; }
  }
  if (AllSame) { return FALSE; }
  if (((Len == 7U) && (CompareMem (S, "unknown", 7U) == 0)) ||
      ((Len == 7U) && (CompareMem (S, "UNKNOWN", 7U) == 0)) ||
      ((Len == 4U) && (CompareMem (S, "none", 4U) == 0)) ||
      ((Len == 10U) && (CompareMem (S, "0123456789", 10U) == 0))) {
    return FALSE;
  }
  return TRUE;
}

// Extract a hardware serial from a validated version-17 FDT: checks root /serial-number
// first, then /chosen/bootargs for "androidboot.serialno=<token>".
STATIC
BOOLEAN
DarwinFdtExtractSerial (CONST UINT8 *Fdt, UINTN MaxSize, CHAR8 *Out, UINTN OutCap, UINTN *OutLen)
{
  UINT32  Total;
  UINT32  StructOff;
  UINT32  StructSize;
  UINT32  StringsOff;
  UINT32  StringsSize;
  UINTN   Off;
  UINTN   End;
  UINTN   Depth = 0U;
  BOOLEAN InChosen = FALSE;
  BOOLEAN Found = FALSE;
  CHAR8   Fallback[64];
  UINTN   FallbackLen = 0U;

  if ((Fdt == NULL) || (Out == NULL) || (OutCap < 8U) || (MaxSize < 40U)) { return FALSE; }
  if ((DarwinIdBe32 (Fdt) != 0xD00DFEEDU) || (DarwinIdBe32 (Fdt + 20U) < 17U)) { return FALSE; }
  Total = DarwinIdBe32 (Fdt + 4U);
  StructOff = DarwinIdBe32 (Fdt + 8U);
  StringsOff = DarwinIdBe32 (Fdt + 12U);
  StringsSize = DarwinIdBe32 (Fdt + 32U);
  StructSize = DarwinIdBe32 (Fdt + 36U);
  if ((Total < 40U) || (Total > MaxSize) ||
      (StructOff > Total) || (StructSize > Total - StructOff) ||
      (StringsOff > Total) || (StringsSize > Total - StringsOff) ||
      ((StructOff & 3U) != 0U)) {
    return FALSE;
  }
  Off = StructOff;
  End = (UINTN)StructOff + (UINTN)StructSize;
  while (Off + 4U <= End) {
    UINT32  Tok = DarwinIdBe32 (Fdt + Off);
    Off += 4U;
    if (Tok == 1U) { // FDT_BEGIN_NODE
      UINTN  NameStart = Off;
      while ((Off < End) && (Fdt[Off] != 0)) { Off++; }
      if (Off >= End) { return FALSE; }
      UINTN  NameLen = Off - NameStart;
      Off = (Off + 4U) & ~(UINTN)3U;
      if ((Depth == 1U) && (NameLen == 6U) && (CompareMem (Fdt + NameStart, "chosen", 6U) == 0)) {
        InChosen = TRUE;
      }
      Depth++;
    } else if (Tok == 2U) { // FDT_END_NODE
      if (Depth == 0U) { return FALSE; }
      Depth--;
      if (Depth == 1U) { InChosen = FALSE; }
    } else if (Tok == 3U) { // FDT_PROP
      if (Off + 8U > End) { return FALSE; }
      UINT32  PLen = DarwinIdBe32 (Fdt + Off);
      UINT32  NameOff = DarwinIdBe32 (Fdt + Off + 4U);
      Off += 8U;
      UINTN   Padded = ((UINTN)PLen + 3U) & ~(UINTN)3U;
      if ((PLen > End - Off) || (Padded > End - Off) || (NameOff >= StringsSize)) { return FALSE; }
      CONST UINT8  *PData = Fdt + Off;
      CONST CHAR8  *PName = (CONST CHAR8 *)(Fdt + StringsOff + NameOff);
      UINTN        MaxName = StringsSize - NameOff;
      if ((Depth == 1U) && (MaxName >= 14U) && (CompareMem (PName, "serial-number", 14U) == 0)) {
        UINTN  SLen = 0U;
        while ((SLen < PLen) && (PData[SLen] != 0)) { SLen++; }
        if (DarwinIdSerialValid ((CONST CHAR8 *)PData, SLen) && (SLen < OutCap)) {
          CopyMem (Out, PData, SLen);
          Out[SLen] = '\0';
          if (OutLen != NULL) { *OutLen = SLen; }
          Found = TRUE;
        }
      } else if (InChosen && (Depth == 2U) && (MaxName >= 9U) && (CompareMem (PName, "bootargs", 9U) == 0)) {
        STATIC CONST CHAR8  kKey[] = "androidboot.serialno=";
        UINTN               KLen = sizeof (kKey) - 1U;
        UINTN               Pos = 0U;
        while (Pos + KLen < PLen) {
          if (((Pos == 0U) || (PData[Pos - 1U] == ' ') || (PData[Pos - 1U] == '\t')) &&
              (CompareMem (PData + Pos, kKey, KLen) == 0)) {
            UINTN  VStart = Pos + KLen;
            UINTN  VEnd = VStart;
            while ((VEnd < PLen) && (PData[VEnd] != 0) && (PData[VEnd] != ' ') && (PData[VEnd] != '\t')) { VEnd++; }
            UINTN  VLen = VEnd - VStart;
            if (DarwinIdSerialValid ((CONST CHAR8 *)(PData + VStart), VLen) && (VLen < sizeof (Fallback))) {
              CopyMem (Fallback, PData + VStart, VLen);
              Fallback[VLen] = '\0';
              FallbackLen = VLen;
            }
            break;
          }
          Pos++;
        }
      }
      Off += Padded;
    } else if (Tok == 4U) { // FDT_NOP
      continue;
    } else if (Tok == 9U) { // FDT_END
      break;
    } else {
      return FALSE;
    }
  }
  if (Found) { return TRUE; }
  if ((FallbackLen > 0U) && (FallbackLen < OutCap)) {
    CopyMem (Out, Fallback, FallbackLen + 1U);
    if (OutLen != NULL) { *OutLen = FallbackLen; }
    return TRUE;
  }
  return FALSE;
}

// ---- Apple Device Tree (ADT) upsert helpers ----

STATIC
BOOLEAN
DarwinAdtPropSpan (CONST UINT8 *Tree, UINTN TreeLen, UINTN Pos, UINTN *ValLen, UINTN *PadLen)
{
  UINTN  Raw;
  UINTN  Len;
  UINTN  Pad;

  if ((Pos > TreeLen) || (TreeLen - Pos < 36U)) { return FALSE; }
  Raw = DarwinIdLe32 (Tree + Pos + 32U);
  Len = Raw & 0x7FFFFFFFU;
  if (Len > TreeLen - Pos - 36U) { return FALSE; }
  Pad = (Len + 3U) & ~(UINTN)3U;
  if (Pad > TreeLen - Pos - 36U) { return FALSE; }
  *ValLen = Len;
  *PadLen = Pad;
  return TRUE;
}

STATIC
BOOLEAN
DarwinAdtSkipNode (CONST UINT8 *Tree, UINTN TreeLen, UINTN *Pos, UINTN Depth)
{
  UINT32  Props;
  UINT32  Children;
  UINTN   I;
  UINTN   VLen;
  UINTN   Pad;

  if ((Depth > 16U) || (*Pos > TreeLen) || (TreeLen - *Pos < 8U)) { return FALSE; }
  Props = DarwinIdLe32 (Tree + *Pos);
  Children = DarwinIdLe32 (Tree + *Pos + 4U);
  *Pos += 8U;
  for (I = 0; I < Props; I++) {
    if (!DarwinAdtPropSpan (Tree, TreeLen, *Pos, &VLen, &Pad)) { return FALSE; }
    *Pos += 36U + Pad;
  }
  for (I = 0; I < Children; I++) {
    if (!DarwinAdtSkipNode (Tree, TreeLen, Pos, Depth + 1U)) { return FALSE; }
  }
  return TRUE;
}

STATIC
BOOLEAN
DarwinAdtFindChosenNode (CONST UINT8 *Tree, UINTN TreeLen, UINTN *ChosenOff)
{
  UINT32  Props;
  UINT32  Children;
  UINTN   Pos;
  UINTN   I;
  UINTN   C;
  UINTN   VLen;
  UINTN   Pad;

  if ((Tree == NULL) || (TreeLen < 8U) || (ChosenOff == NULL)) { return FALSE; }
  Props = DarwinIdLe32 (Tree);
  Children = DarwinIdLe32 (Tree + 4U);
  Pos = 8U;
  for (I = 0; I < Props; I++) {
    if (!DarwinAdtPropSpan (Tree, TreeLen, Pos, &VLen, &Pad)) { return FALSE; }
    Pos += 36U + Pad;
  }
  for (C = 0; C < Children; C++) {
    UINTN  ChildOff = Pos;
    if ((Pos > TreeLen) || (TreeLen - Pos < 8U)) { return FALSE; }
    UINT32  CProps = DarwinIdLe32 (Tree + Pos);
    UINTN   PPos = Pos + 8U;
    for (I = 0; I < CProps; I++) {
      if (!DarwinAdtPropSpan (Tree, TreeLen, PPos, &VLen, &Pad)) { return FALSE; }
      if ((CompareMem (Tree + PPos, "name", 5U) == 0) &&
          (VLen == 7U) && (CompareMem (Tree + PPos + 36U, "chosen", 7U) == 0)) {
        *ChosenOff = ChildOff;
        return TRUE;
      }
      PPos += 36U + Pad;
    }
    if (!DarwinAdtSkipNode (Tree, TreeLen, &Pos, 1U)) { return FALSE; }
  }
  return FALSE;
}

STATIC
UINT8 *
DarwinAdtFindNodeProp (UINT8 *Tree, UINTN TreeLen, UINTN NodeOff, CONST CHAR8 *Key, UINTN *OutLen)
{
  UINTN   KLen = 0U;
  UINT32  Props;
  UINTN   Pos;
  UINTN   I;
  UINTN   VLen;
  UINTN   Pad;

  if ((Tree == NULL) || (Key == NULL) || (NodeOff > TreeLen) || (TreeLen - NodeOff < 8U)) { return NULL; }
  while ((Key[KLen] != '\0') && (KLen < 32U)) { KLen++; }
  if ((KLen == 0U) || (KLen >= 32U)) { return NULL; }
  Props = DarwinIdLe32 (Tree + NodeOff);
  Pos = NodeOff + 8U;
  for (I = 0; I < Props; I++) {
    if (!DarwinAdtPropSpan (Tree, TreeLen, Pos, &VLen, &Pad)) { return NULL; }
    if (CompareMem (Tree + Pos, Key, KLen + 1U) == 0) {
      if (OutLen != NULL) { *OutLen = VLen; }
      return Tree + Pos + 36U;
    }
    Pos += 36U + Pad;
  }
  return NULL;
}

STATIC
BOOLEAN
DarwinAdtSetNodeProp (UINT8 *Tree, UINTN *TreeLen, UINTN TreeCap, UINTN NodeOff,
                      CONST CHAR8 *Key, CONST UINT8 *Val, UINTN ValLen)
{
  UINTN   KLen = 0U;
  UINT32  Props;
  UINTN   Pos;
  UINTN   I;
  UINTN   VLen;
  UINTN   Pad;
  UINTN   OldSpan = 0U;
  UINTN   NewPad;
  UINTN   NewSpan;

  if ((Tree == NULL) || (TreeLen == NULL) || (Key == NULL) || ((Val == NULL) && (ValLen != 0U))) { return FALSE; }
  while ((Key[KLen] != '\0') && (KLen < 32U)) { KLen++; }
  if ((KLen == 0U) || (KLen >= 32U) || (*TreeLen > TreeCap) ||
      (NodeOff > *TreeLen) || (*TreeLen - NodeOff < 8U) || (ValLen > TreeCap)) {
    return FALSE;
  }
  Props = DarwinIdLe32 (Tree + NodeOff);
  Pos = NodeOff + 8U;
  for (I = 0; I < Props; I++) {
    if (!DarwinAdtPropSpan (Tree, *TreeLen, Pos, &VLen, &Pad)) { return FALSE; }
    if (CompareMem (Tree + Pos, Key, KLen + 1U) == 0) {
      OldSpan = 36U + Pad;
      break;
    }
    Pos += 36U + Pad;
  }
  NewPad = (ValLen + 3U) & ~(UINTN)3U;
  NewSpan = 36U + NewPad;
  if ((NewSpan > OldSpan) && ((NewSpan - OldSpan) > (TreeCap - *TreeLen))) { return FALSE; }
  if (NewSpan != OldSpan) {
    CopyMem (Tree + Pos + NewSpan, Tree + Pos + OldSpan, *TreeLen - (Pos + OldSpan));
  }
  ZeroMem (Tree + Pos, NewSpan);
  CopyMem (Tree + Pos, Key, KLen);
  DarwinIdPutLe32 (Tree + Pos + 32U, (UINT32)ValLen);
  if (ValLen != 0U) { CopyMem (Tree + Pos + 36U, Val, ValLen); }
  if (OldSpan == 0U) { DarwinIdPutLe32 (Tree + NodeOff, Props + 1U); }
  *TreeLen = *TreeLen - OldSpan + NewSpan;
  return TRUE;
}

// ---- XNU CHRP V1/V2 NVRAM (/chosen/nvram-proxy-data) variable upsert ----
// Matches XNU iokit/Kernel/IONVRAMCHRPHandler.cpp:
//   - Header at 0: chrp_nvram_header (16B: sig=0x70, cksum, len/16, "nvram" or "2nvram"),
//                  adler32 at +16 covering bytes [20..Size), generation at +20.
//   - "common" / "2common" partition: NUL-terminated "key=val\0" entries where binary 0x00 and
//     0xFF runs in val are escaped as (0xFF, count) and (0xFF, 0x80 | count).

STATIC
BOOLEAN
DarwinChrpEscape (CONST UINT8 *Val, UINTN ValLen, UINT8 *Out, UINTN OutCap, UINTN *OutLen)
{
  UINTN  I = 0U;
  UINTN  W = 0U;

  while (I < ValLen) {
    UINT8  B = Val[I];
    if ((B == 0x00U) || (B == 0xFFU)) {
      UINTN  Run = 1U;
      while ((Run < 0x7FU) && ((I + Run) < ValLen) && (Val[I + Run] == B)) { Run++; }
      if (W + 2U > OutCap) { return FALSE; }
      Out[W++] = 0xFFU;
      Out[W++] = (UINT8)((B & 0x80U) | (UINT8)Run);
      I += Run;
    } else {
      if (W + 1U > OutCap) { return FALSE; }
      Out[W++] = B;
      I++;
    }
  }
  *OutLen = W;
  return TRUE;
}

STATIC
BOOLEAN
DarwinNvramChrpSetVar (UINT8 *Nv, UINTN NvSize, CONST CHAR8 *Key, CONST UINT8 *Val, UINTN ValLen)
{
  UINTN   KLen = 0U;
  UINTN   Off = 0U;
  UINTN   ComOff = 0U;
  UINTN   ComLen = 0U;
  UINT8   Esc[128];
  UINTN   EscLen = 0U;
  UINTN   Scan = 0U;
  UINTN   MatchStart = 0U;
  UINTN   MatchLen = 0U;
  UINTN   UsedEnd = 0U;
  UINTN   EntryLen;
  UINTN   WriteAt;

  if ((Nv == NULL) || (NvSize < 64U) || (Key == NULL) || ((Val == NULL) && (ValLen != 0U))) { return FALSE; }
  while ((Key[KLen] != '\0') && (KLen < 128U)) {
    if (Key[KLen] == '=') { return FALSE; }
    KLen++;
  }
  if ((KLen == 0U) || (KLen >= 128U)) { return FALSE; }
  if ((Nv[0] != 0x70U) ||
      ((CompareMem (Nv + 4U, "nvram", 6U) != 0) && (CompareMem (Nv + 4U, "2nvram", 7U) != 0))) {
    return FALSE;
  }
  if (DarwinIdLe32 (Nv + 16U) != DarwinIdAdler32 (Nv + 20U, NvSize - 20U)) { return FALSE; }
  if (!DarwinChrpEscape (Val, ValLen, Esc, sizeof (Esc), &EscLen)) { return FALSE; }

  while (Off + 16U <= NvSize) {
    UINTN  PLen = (UINTN)DarwinIdLe16 (Nv + Off + 2U) * 16U;
    if ((PLen < 16U) || (PLen > NvSize - Off)) { break; }
    if ((CompareMem (Nv + Off + 4U, "common", 7U) == 0) ||
        (CompareMem (Nv + Off + 4U, "2common", 8U) == 0)) {
      ComOff = Off + 16U;
      ComLen = PLen - 16U;
      break;
    }
    Off += PLen;
  }
  if ((ComOff == 0U) || (ComLen < 4U)) { return FALSE; }

  // Walk existing NUL-terminated entries inside the common partition.
  while (Scan < ComLen) {
    if (Nv[ComOff + Scan] == 0U) { break; }
    UINTN  Start = Scan;
    while ((Scan < ComLen) && (Nv[ComOff + Scan] != 0U)) { Scan++; }
    if (Scan >= ComLen) { return FALSE; }
    Scan++; // include NUL terminator
    UINTN  Len = Scan - Start;
    if ((Len > KLen + 1U) &&
        (CompareMem (Nv + ComOff + Start, Key, KLen) == 0) &&
        (Nv[ComOff + Start + KLen] == '=')) {
      MatchStart = Start;
      MatchLen = Len;
    }
  }
  UsedEnd = Scan;
  EntryLen = KLen + 1U + EscLen + 1U; // "key=esc\0"
  // Reserve at least 1 trailing NUL byte at the end of the common partition.
  if (EntryLen > (ComLen - 1U) - (UsedEnd - MatchLen)) { return FALSE; }

  if (MatchLen != 0U) {
    WriteAt = MatchStart;
    if (EntryLen != MatchLen) {
      CopyMem (Nv + ComOff + MatchStart + EntryLen,
               Nv + ComOff + MatchStart + MatchLen,
               UsedEnd - (MatchStart + MatchLen));
    }
    UsedEnd = UsedEnd - MatchLen + EntryLen;
  } else {
    WriteAt = UsedEnd;
    UsedEnd += EntryLen;
  }
  CopyMem (Nv + ComOff + WriteAt, Key, KLen);
  Nv[ComOff + WriteAt + KLen] = '=';
  if (EscLen != 0U) { CopyMem (Nv + ComOff + WriteAt + KLen + 1U, Esc, EscLen); }
  Nv[ComOff + WriteAt + KLen + 1U + EscLen] = '\0';
  ZeroMem (Nv + ComOff + UsedEnd, ComLen - UsedEnd);
  DarwinIdPutLe32 (Nv + 16U, DarwinIdAdler32 (Nv + 20U, NvSize - 20U));
  return TRUE;
}

// Apply a validated per-device identity to the ADT buffer (which must have at least
// DARWIN_ADT_IDENTITY_PAD bytes of spare capacity above *TreeLen).
STATIC
BOOLEAN
DarwinIdentityApplyToAdt (UINT8 *Tree, UINTN *TreeLen, UINTN TreeCap,
                          CONST DARWIN_DEVICE_IDENTITY *Id,
                          CONST CHAR8 *Source,
                          BOOLEAN *NvramApplied, BOOLEAN *RootApplied)
{
  UINTN    ChosenOff = 0U;
  UINTN    NvLen = 0U;
  UINT8    *Nv;
  BOOLEAN  NvOk = FALSE;
  BOOLEAN  RootOk = FALSE;

  if (NvramApplied != NULL) { *NvramApplied = FALSE; }
  if (RootApplied != NULL) { *RootApplied = FALSE; }
  if ((Tree == NULL) || (TreeLen == NULL) || (Id == NULL) || !Id->Present) { return FALSE; }

  if (!DarwinAdtFindChosenNode (Tree, *TreeLen, &ChosenOff)) { return FALSE; }
  if (!DarwinAdtSetNodeProp (Tree, TreeLen, TreeCap, ChosenOff, "unique-chip-id", Id->Ecid, DARWIN_ECID_LEN)) {
    return FALSE;
  }
  // AppleAccount Absinthe (NACInit) and Wi-Fi drivers read /chosen/mac-address-wifi0
  // (matching the 6-byte NVRAM ROM value).
  if (!DarwinAdtSetNodeProp (Tree, TreeLen, TreeCap, ChosenOff, "mac-address-wifi0", Id->Mac, DARWIN_ROM_LEN)) {
    return FALSE;
  }
  if ((Source != NULL) && (Source[0] != '\0')) {
    UINTN  SLen = 0U;
    while ((SLen < 31U) && (Source[SLen] != '\0')) { SLen++; }
    (VOID)DarwinAdtSetNodeProp (Tree, TreeLen, TreeCap, ChosenOff, "darwinboot-identity-source",
                                (CONST UINT8 *)Source, SLen + 1U);
  }
  Nv = DarwinAdtFindNodeProp (Tree, *TreeLen, ChosenOff, "nvram-proxy-data", &NvLen);
  if ((Nv != NULL) && (NvLen >= 64U)) {
    NvOk = DarwinNvramChrpSetVar (Nv, NvLen, "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:MLB",
                                  (CONST UINT8 *)Id->Mlb, DARWIN_MLB_LEN) &&
           DarwinNvramChrpSetVar (Nv, NvLen, "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:ROM",
                                  Id->Mac, DARWIN_ROM_LEN);
  }
  RootOk = DarwinAdtSetNodeProp (Tree, TreeLen, TreeCap, 0U, "serial-number",
                                 (CONST UINT8 *)Id->Serial, DARWIN_SERIAL_LEN + 1U) &&
           DarwinAdtSetNodeProp (Tree, TreeLen, TreeCap, 0U, "mlb-serial-number",
                                 (CONST UINT8 *)Id->Mlb, DARWIN_MLB_LEN + 1U);
  if (NvramApplied != NULL) { *NvramApplied = NvOk; }
  if (RootApplied != NULL) { *RootApplied = RootOk; }
  return RootOk;
}

#endif
