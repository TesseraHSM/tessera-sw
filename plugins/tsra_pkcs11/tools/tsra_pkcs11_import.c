// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/*
 * Imports a private key from a PEM file into the token. The token takes keys
 * from outside only by unwrap, never in clear, so the tool wraps the key for
 * the partition's RSA unwrapping key with CKM_RSA_AES_KEY_WRAP and hands the
 * blob to C_UnwrapKey: RSA-OAEP (SHA-256, MGF1 with SHA-256, no label) of a
 * fresh AES-256 key-encryption key, then the PKCS#8 key wrapped under it with
 * RFC 5649. The unwrap stores the private key and its public key as token
 * objects with the given label and ID; the private key does exactly one
 * thing, as the device requires.
 *
 *   tsra_pkcs11_import --module <module.so> --key <key.pem>
 *                      --usage sign|decrypt|derive [--label <label>]
 *                      [--id <hex>] [--slot <id>]
 *   tsra_pkcs11_import --module <module.so> --key <key.pem> --blob <out-file>
 *
 * The PIN is the first line of standard input, never an argument, so it shows
 * in no process list. --blob writes the wrapped key to a file instead of
 * unwrapping it, for a caller that unwraps it itself (the conformance gate's
 * RSA fixture). Without --id the module names both objects by the SHA-1 of
 * the public key. The tool reports the ID, the given one or the one it reads
 * back; a failed read-back leaves it out of the report, not the key off the
 * token.
 *
 * Accepted keys: RSA of 2048, 3072 or 4096 bits, which sign or decrypt, and EC
 * on P-256, P-384 or P-521, which sign or derive: the sizes and curves the
 * device unwraps. The tool refuses anything else before it loads the module,
 * and an encrypted PEM too; decrypt it with `openssl pkey` first.
 *
 * The key's plaintext exists only in this process, as it does in the PEM
 * file. The tool wipes the copies it makes (the PKCS#8 bytes, the
 * key-encryption key and the PIN) before it exits, and reads standard input
 * unbuffered, so no stdio buffer keeps the PIN. The module takes its device
 * and store settings from the environment, as in every process that loads it.
 *
 * Exit status: 0 when the key is on the token (or the blob written), 1 when
 * the import fails, 2 for a usage error.
 */

#include "tsra_pkcs11_compat.h"

#include <dlfcn.h>
#include <getopt.h>
#include <limits.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The AES-256 key-encryption key. */
#define KEK_BYTES 32
/* The partition's unwrapping key: RSA-2048, so its modulus fits this. */
#define UNWRAP_MODULUS_MAX 256
#define EXPONENT_MAX 8
#define UNWRAP_BITS 2048
/* What RFC 5649 adds at most: padding to a semiblock, and one semiblock. */
#define KWP_GROWTH 16
/* A PIN line; the token's own limit (16 bytes) is the token's to enforce. */
#define PIN_MAX 256
/* The exit status of a usage error (a failed import exits 1). */
#define EXIT_USAGE 2

#define USAGE                                                                                      \
    "usage: tsra_pkcs11_import --module <module.so> --key <key.pem>\n"                             \
    "                          --usage sign|decrypt|derive [--label <label>]\n"                    \
    "                          [--id <hex>] [--slot <id>]\n"                                       \
    "       tsra_pkcs11_import --module <module.so> --key <key.pem> --blob <out-file>\n"           \
    "The PIN is read from the first line of standard input.\n"

/* Run one PKCS#11 call; on failure name the function and stop. */
#define P11_CALL(name, call)                                                                       \
    do                                                                                             \
    {                                                                                              \
        rv = (call);                                                                               \
        if (rv != CKR_OK)                                                                          \
        {                                                                                          \
            fprintf(stderr, "tsra_pkcs11_import: %s failed: 0x%lx\n", (name), (unsigned long)rv);  \
            goto cleanup;                                                                          \
        }                                                                                          \
    } while (0)

/* Fail with the step's name when `ok` is false. */
#define SSL_CALL(ok, what)                                                                         \
    do                                                                                             \
    {                                                                                              \
        if (!(ok))                                                                                 \
        {                                                                                          \
            fprintf(stderr, "tsra_pkcs11_import: %s failed\n", (what));                            \
            goto cleanup;                                                                          \
        }                                                                                          \
    } while (0)

/* The RSA sizes and EC curves (as OpenSSL names them) the device unwraps. */
static const int RSA_BITS[] = { 2048, 3072, 4096 };
static const char *const CURVES[] = { "prime256v1", "secp384r1", "secp521r1" };
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
/* Room for any curve name OpenSSL reports. */
#define GROUP_NAME_MAX 64

/* Refuses every passphrase prompt, so an encrypted PEM fails instead of blocking. */
static int no_passphrase(char *buf, int size, int rwflag, void *u)
{
    (void)buf;
    (void)size;
    (void)rwflag;
    (void)u;
    return 0;
}

/*
 * Reads the PIN from the first line of standard input, without its line end,
 * into `pin` (`cap` bytes, not terminated). Standard input is unbuffered (see
 * main), so the PIN is in no buffer the tool cannot wipe. An empty input is an
 * empty PIN, which the token takes only when a default PIN is configured.
 * Returns false for a line longer than `cap` or one with a NUL byte, which
 * would cut the PIN short.
 */
static bool read_pin(char *pin, size_t cap, size_t *len)
{
    size_t n = 0;
    int c = 0;
    while (((c = getchar()) != EOF) && (c != '\n'))
    {
        if ((c == '\0') || (n == cap))
        {
            return false;
        }
        pin[n++] = (char)c;
    }
    if ((n > 0) && (pin[n - 1] == '\r'))
    {
        n--;
    }
    *len = n;
    return true;
}

/*
 * Decides whether the device unwraps `key` and the usage suits it: sets the
 * key type and the usage attribute, or prints why not and returns false.
 */
static bool check_key(EVP_PKEY *key, const char *usage, CK_KEY_TYPE *type, CK_ATTRIBUTE_TYPE *attr)
{
    if (EVP_PKEY_is_a(key, "RSA") == 1)
    {
        int bits = EVP_PKEY_get_bits(key);
        size_t i = 0;
        while ((i < COUNT(RSA_BITS)) && (bits != RSA_BITS[i]))
        {
            i++;
        }
        if (i == COUNT(RSA_BITS))
        {
            fprintf(
                stderr,
                "tsra_pkcs11_import: an RSA key of %d bits is not supported "
                "(2048, 3072 or 4096)\n",
                bits
            );
            return false;
        }
        *type = CKK_RSA;
    }
    else if (EVP_PKEY_is_a(key, "EC") == 1)
    {
        char group[GROUP_NAME_MAX] = "";
        size_t i = 0;
        (void)EVP_PKEY_get_group_name(key, group, sizeof(group), NULL);
        while ((i < COUNT(CURVES)) && (strcmp(group, CURVES[i]) != 0))
        {
            i++;
        }
        if (i == COUNT(CURVES))
        {
            fprintf(
                stderr,
                "tsra_pkcs11_import: the curve %s is not supported "
                "(P-256, P-384 or P-521)\n",
                (group[0] != '\0') ? group : "(unnamed)"
            );
            return false;
        }
        *type = CKK_EC;
    }
    else
    {
        fprintf(
            stderr,
            "tsra_pkcs11_import: a key of type %s is not supported (RSA or EC)\n",
            EVP_PKEY_get0_type_name(key)
        );
        return false;
    }
    if (usage == NULL)
    {
        return true; /* --blob: the caller's unwrap template decides */
    }
    if (strcmp(usage, "sign") == 0)
    {
        *attr = CKA_SIGN;
    }
    else if ((strcmp(usage, "decrypt") == 0) && (*type == CKK_RSA))
    {
        *attr = CKA_DECRYPT;
    }
    else if ((strcmp(usage, "derive") == 0) && (*type == CKK_EC))
    {
        *attr = CKA_DERIVE;
    }
    else
    {
        fprintf(
            stderr,
            "tsra_pkcs11_import: usage %s does not suit an %s key "
            "(RSA: sign or decrypt, EC: sign or derive)\n",
            usage,
            (*type == CKK_RSA) ? "RSA" : "EC"
        );
        return false;
    }
    return true;
}

int main(int argc, char **argv)
{
    static const struct option OPTIONS[] = {
        { "module", required_argument, NULL, 'm' }, { "key", required_argument, NULL, 'k' },
        { "usage", required_argument, NULL, 'u' },  { "label", required_argument, NULL, 'l' },
        { "id", required_argument, NULL, 'i' },     { "slot", required_argument, NULL, 's' },
        { "blob", required_argument, NULL, 'b' },   { NULL, 0, NULL, 0 },
    };
    const char *module = NULL;
    const char *key_path = NULL;
    const char *usage = NULL;
    const char *label = NULL;
    const char *id_hex = NULL;
    const char *slot_arg = NULL;
    const char *blob_path = NULL;
    int opt = 0;
    while ((opt = getopt_long(argc, argv, "", OPTIONS, NULL)) != -1)
    {
        switch (opt)
        {
        case 'm':
            module = optarg;
            break;
        case 'k':
            key_path = optarg;
            break;
        case 'u':
            usage = optarg;
            break;
        case 'l':
            label = optarg;
            break;
        case 'i':
            id_hex = optarg;
            break;
        case 's':
            slot_arg = optarg;
            break;
        case 'b':
            blob_path = optarg;
            break;
        default:
            fputs(USAGE, stderr);
            return EXIT_USAGE;
        }
    }
    /* --blob writes the wrapped key only, so the object options have no use there. */
    bool blob_only = (blob_path != NULL);
    bool object_opts = (usage != NULL) || (label != NULL) || (id_hex != NULL);
    if ((optind != argc) || (module == NULL) || (key_path == NULL) ||
        (blob_only ? object_opts : (usage == NULL)))
    {
        fputs(USAGE, stderr);
        return EXIT_USAGE;
    }
    CK_SLOT_ID slot = 0;
    if (slot_arg != NULL)
    {
        char *end = NULL;
        slot = (CK_SLOT_ID)strtoul(slot_arg, &end, 10);
        if ((slot_arg[0] < '0') || (slot_arg[0] > '9') || (*end != '\0'))
        {
            fprintf(stderr, "tsra_pkcs11_import: --slot %s is not a number\n", slot_arg);
            return EXIT_USAGE;
        }
    }
    long id_len = 0;
    unsigned char *id = (id_hex != NULL) ? OPENSSL_hexstr2buf(id_hex, &id_len) : NULL;
    if ((id_hex != NULL) && ((id == NULL) || (id_len == 0)))
    {
        OPENSSL_free(id);
        fprintf(stderr, "tsra_pkcs11_import: --id %s is not hex\n", id_hex);
        return EXIT_USAGE;
    }
    /* Unbuffered before the first read, so no stdio buffer holds the PIN. */
    (void)setvbuf(stdin, NULL, _IONBF, 0);

    int status = 1;
    CK_RV rv = CKR_OK;
    void *dl = NULL;
    CK_FUNCTION_LIST_PTR p11 = NULL;
    bool initialized = false;
    CK_SESSION_HANDLE s = CK_INVALID_HANDLE;
    OSSL_LIB_CTX *ctx = NULL;
    OSSL_PROVIDER *prov = NULL;
    BIO *in = NULL;
    EVP_PKEY *key = NULL;
    EVP_PKEY *wrapping = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_CIPHER *kwp = NULL;
    EVP_CIPHER_CTX *cctx = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;
    BIGNUM *n = NULL;
    BIGNUM *e = NULL;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    unsigned char *der = NULL;
    int der_len = 0;
    unsigned char *blob = NULL;
    size_t blob_len = 0;
    unsigned char kek[KEK_BYTES];
    char pin[PIN_MAX];
    size_t pin_len = 0;
    FILE *out = NULL;
    CK_SLOT_ID *slots = NULL;
    unsigned char *got_id = NULL;
    CK_KEY_TYPE type = CKK_RSA;
    CK_ATTRIBUTE_TYPE usage_attr = CKA_SIGN;

    /* The key first: a file the device cannot take fails before any login. */
    ctx = OSSL_LIB_CTX_new(); /* of its own: the module shares this process's libcrypto */
    prov = (ctx != NULL) ? OSSL_PROVIDER_load(ctx, "default") : NULL;
    SSL_CALL(prov != NULL, "the default provider");
    in = BIO_new_file(key_path, "r");
    key =
        (in != NULL) ? PEM_read_bio_PrivateKey_ex(in, NULL, no_passphrase, NULL, ctx, NULL) : NULL;
    if (key == NULL)
    {
        fprintf(
            stderr,
            "tsra_pkcs11_import: %s holds no PEM private key (or an encrypted one)\n",
            key_path
        );
        goto cleanup;
    }
    if (!check_key(key, usage, &type, &usage_attr))
    {
        goto cleanup;
    }
    if (!read_pin(pin, sizeof(pin), &pin_len))
    {
        fprintf(
            stderr,
            "tsra_pkcs11_import: the PIN line is longer than %d bytes or holds a NUL byte\n",
            PIN_MAX
        );
        goto cleanup;
    }
    p8 = EVP_PKEY2PKCS8(key);
    der_len = (p8 != NULL) ? i2d_PKCS8_PRIV_KEY_INFO(p8, &der) : -1;
    SSL_CALL(der_len > 0, "PKCS#8 encoding");

    dl = dlopen(module, RTLD_NOW | RTLD_LOCAL);
    if (dl == NULL)
    {
        fprintf(stderr, "tsra_pkcs11_import: %s\n", dlerror());
        goto cleanup;
    }
    CK_C_GetFunctionList get_list = (CK_C_GetFunctionList)dlsym(dl, "C_GetFunctionList");
    if ((get_list == NULL) || (get_list(&p11) != CKR_OK))
    {
        fprintf(stderr, "tsra_pkcs11_import: no function list in %s\n", module);
        goto cleanup;
    }
    P11_CALL("C_Initialize", p11->C_Initialize(NULL_PTR));
    initialized = true;
    if (slot_arg == NULL)
    {
        CK_ULONG slots_n = 0;
        P11_CALL("C_GetSlotList", p11->C_GetSlotList(CK_TRUE, NULL_PTR, &slots_n));
        if (slots_n == 0)
        {
            fprintf(stderr, "tsra_pkcs11_import: no token\n");
            goto cleanup;
        }
        slots = malloc(slots_n * sizeof(*slots));
        SSL_CALL(slots != NULL, "the slot list");
        P11_CALL("C_GetSlotList", p11->C_GetSlotList(CK_TRUE, slots, &slots_n));
        slot = slots[0];
    }
    P11_CALL(
        "C_OpenSession",
        p11->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &s)
    );
    P11_CALL("C_Login", p11->C_Login(s, CKU_USER, (CK_UTF8CHAR_PTR)pin, (CK_ULONG)pin_len));

    /* The partition's unwrapping key, as the module hands it out: session objects. */
    CK_BYTE modulus[UNWRAP_MODULUS_MAX];
    CK_BYTE exponent[EXPONENT_MAX];
    CK_ULONG bits = UNWRAP_BITS;
    CK_BBOOL yes = CK_TRUE;
    CK_MECHANISM gen = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL_PTR, 0 };
    CK_ATTRIBUTE pub_tmpl[] = { { CKA_MODULUS_BITS, &bits, sizeof(bits) },
                                { CKA_WRAP, &yes, sizeof(yes) } };
    CK_ATTRIBUTE priv_tmpl[] = { { CKA_UNWRAP, &yes, sizeof(yes) } };
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE unwrapping = CK_INVALID_HANDLE;
    CK_ATTRIBUTE read[] = { { CKA_MODULUS, modulus, sizeof(modulus) },
                            { CKA_PUBLIC_EXPONENT, exponent, sizeof(exponent) } };
    P11_CALL(
        "C_GenerateKeyPair",
        p11->C_GenerateKeyPair(
            s,
            &gen,
            pub_tmpl,
            COUNT(pub_tmpl),
            priv_tmpl,
            COUNT(priv_tmpl),
            &pub,
            &unwrapping
        )
    );
    P11_CALL("C_GetAttributeValue", p11->C_GetAttributeValue(s, pub, read, COUNT(read)));

    /* Each length is at most its buffer's: a longer value fails the call above. */
    n = BN_bin2bn(modulus, (int)read[0].ulValueLen, NULL);
    e = BN_bin2bn(exponent, (int)read[1].ulValueLen, NULL);
    bld = OSSL_PARAM_BLD_new();
    SSL_CALL(
        (n != NULL) && (e != NULL) && (bld != NULL) &&
            (OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n) == 1) &&
            (OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e) == 1) &&
            ((params = OSSL_PARAM_BLD_to_param(bld)) != NULL),
        "the unwrapping key's parameters"
    );
    pctx = EVP_PKEY_CTX_new_from_name(ctx, "RSA", NULL);
    SSL_CALL(
        (pctx != NULL) && (EVP_PKEY_fromdata_init(pctx) == 1) &&
            (EVP_PKEY_fromdata(pctx, &wrapping, EVP_PKEY_PUBLIC_KEY, params) == 1),
        "the unwrapping key"
    );
    EVP_PKEY_CTX_free(pctx);
    pctx = NULL;

    /* OAEP block of the KEK, then the key wrapped under it. */
    SSL_CALL(RAND_bytes_ex(ctx, kek, sizeof(kek), 0) == 1, "the key-encryption key");
    pctx = EVP_PKEY_CTX_new_from_pkey(ctx, wrapping, NULL);
    size_t oaep_len = 0;
    SSL_CALL(
        (pctx != NULL) && (EVP_PKEY_encrypt_init(pctx) == 1) &&
            (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_OAEP_PADDING) == 1) &&
            (EVP_PKEY_CTX_set_rsa_oaep_md_name(pctx, "SHA256", NULL) == 1) &&
            (EVP_PKEY_CTX_set_rsa_mgf1_md_name(pctx, "SHA256", NULL) == 1) &&
            (EVP_PKEY_encrypt(pctx, NULL, &oaep_len, kek, sizeof(kek)) == 1),
        "OAEP sizing"
    );
    blob = OPENSSL_malloc(oaep_len + (size_t)der_len + KWP_GROWTH);
    SSL_CALL(blob != NULL, "the blob buffer");
    blob_len = oaep_len;
    SSL_CALL(EVP_PKEY_encrypt(pctx, blob, &blob_len, kek, sizeof(kek)) == 1, "OAEP");
    kwp = EVP_CIPHER_fetch(ctx, "AES-256-WRAP-PAD", NULL);
    cctx = EVP_CIPHER_CTX_new();
    int part = 0;
    int last = 0;
    SSL_CALL(kwp != NULL, "AES-256-WRAP-PAD");
    SSL_CALL(cctx != NULL, "a cipher context");
    EVP_CIPHER_CTX_set_flags(cctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    SSL_CALL(
        (EVP_EncryptInit_ex2(cctx, kwp, kek, NULL, NULL) == 1) &&
            (EVP_EncryptUpdate(cctx, blob + blob_len, &part, der, der_len) == 1) &&
            (EVP_EncryptFinal_ex(cctx, blob + blob_len + part, &last) == 1),
        "RFC 5649"
    );
    blob_len += (size_t)part + (size_t)last;

    if (blob_only)
    {
        out = fopen(blob_path, "wb");
        SSL_CALL((out != NULL) && (fwrite(blob, 1, blob_len, out) == blob_len), blob_path);
        status = (fclose(out) == 0) ? 0 : 1;
        out = NULL;
        goto cleanup;
    }

    CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
    CK_RSA_PKCS_OAEP_PARAMS oaep = { CKM_SHA256, CKG_MGF1_SHA256, CKZ_DATA_SPECIFIED, NULL_PTR, 0 };
    CK_RSA_AES_KEY_WRAP_PARAMS wrap = { KEK_BYTES * CHAR_BIT, &oaep };
    CK_MECHANISM unwrap = { CKM_RSA_AES_KEY_WRAP, &wrap, sizeof(wrap) };
    CK_ATTRIBUTE base[] = { { CKA_CLASS, &cls, sizeof(cls) },
                            { CKA_KEY_TYPE, &type, sizeof(type) },
                            { CKA_TOKEN, &yes, sizeof(yes) },
                            { usage_attr, &yes, sizeof(yes) } };
    CK_ATTRIBUTE tmpl[COUNT(base) + 2]; /* and the label and the ID */
    memcpy(tmpl, base, sizeof(base));
    CK_ULONG count = COUNT(base);
    if (label != NULL)
    {
        tmpl[count++] = (CK_ATTRIBUTE){ CKA_LABEL, (CK_VOID_PTR)label, (CK_ULONG)strlen(label) };
    }
    if (id != NULL)
    {
        tmpl[count++] = (CK_ATTRIBUTE){ CKA_ID, id, (CK_ULONG)id_len };
    }
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    P11_CALL(
        "C_UnwrapKey",
        p11->C_UnwrapKey(s, &unwrap, unwrapping, blob, (CK_ULONG)blob_len, tmpl, count, &priv)
    );
    status = 0; /* the key pair is on the token; the report below is best effort */

    printf(
        "tsra_pkcs11_import: imported %s key %s as a token key pair",
        (type == CKK_RSA) ? "RSA" : "EC",
        key_path
    );
    /* Without --id the module chose the ID: size it, then read it. */
    CK_ATTRIBUTE id_attr = { CKA_ID, NULL_PTR, 0 };
    if ((id == NULL) && (p11->C_GetAttributeValue(s, priv, &id_attr, 1) == CKR_OK) &&
        (id_attr.ulValueLen != CK_UNAVAILABLE_INFORMATION) &&
        ((got_id = malloc((id_attr.ulValueLen > 0) ? id_attr.ulValueLen : 1)) != NULL))
    {
        id_attr.pValue = got_id;
        if (p11->C_GetAttributeValue(s, priv, &id_attr, 1) != CKR_OK)
        {
            id_attr.ulValueLen = 0;
        }
    }
    const unsigned char *shown = (id != NULL) ? id : got_id;
    CK_ULONG shown_len = (id != NULL) ? (CK_ULONG)id_len : id_attr.ulValueLen;
    if (shown != NULL)
    {
        printf(" with ID ");
        for (CK_ULONG i = 0; i < shown_len; i++)
        {
            printf("%02x", shown[i]);
        }
    }
    printf("\n");

cleanup:
    if ((out != NULL) && (fclose(out) != 0))
    {
        status = 1;
    }
    free(slots);
    free(got_id);
    OPENSSL_cleanse(kek, sizeof(kek));
    OPENSSL_cleanse(pin, sizeof(pin));
    OPENSSL_clear_free(der, (size_t)((der_len > 0) ? der_len : 0));
    OPENSSL_free(blob);
    OPENSSL_free(id);
    PKCS8_PRIV_KEY_INFO_free(p8);
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(kwp);
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(wrapping);
    EVP_PKEY_free(key);
    BIO_free(in);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_free(n);
    BN_free(e);
    OSSL_PROVIDER_unload(prov);
    OSSL_LIB_CTX_free(ctx);
    if (s != CK_INVALID_HANDLE)
    {
        (void)p11->C_CloseSession(s); /* the unwrapping key's objects are session objects */
    }
    if (initialized)
    {
        (void)p11->C_Finalize(NULL_PTR);
    }
    if (dl != NULL)
    {
        dlclose(dl);
    }
    return status;
}
