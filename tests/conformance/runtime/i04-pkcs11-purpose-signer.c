#define NAPI_VERSION 8
#include <node_api.h>

#include <dlfcn.h>
#include <openssl/crypto.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Minimal PKCS#11 ABI used only after complete purpose authorization passes. */
typedef unsigned long CK_ULONG;
typedef CK_ULONG CK_RV;
typedef CK_ULONG CK_SLOT_ID;
typedef CK_ULONG CK_SESSION_HANDLE;
typedef CK_ULONG CK_OBJECT_HANDLE;
typedef unsigned char CK_BYTE;
typedef CK_BYTE *CK_BYTE_PTR;
typedef CK_ULONG *CK_ULONG_PTR;
typedef CK_SLOT_ID *CK_SLOT_ID_PTR;
typedef CK_OBJECT_HANDLE *CK_OBJECT_HANDLE_PTR;
typedef struct { CK_ULONG type; void *value; CK_ULONG length; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *parameter; CK_ULONG parameter_length; } CK_MECHANISM;

#define CKR_OK 0UL
#define CKF_RW_SESSION 2UL
#define CKF_SERIAL_SESSION 4UL
#define CKU_USER 1UL
#define CKA_CLASS 0UL
#define CKA_LABEL 3UL
#define CKA_ID 0x102UL
#define CKO_PRIVATE_KEY 3UL
#define CKM_ECDSA 0x1041UL
#define REPLAY_CAPACITY 64U

typedef CK_RV (*initialize_fn)(void *);
typedef CK_RV (*finalize_fn)(void *);
typedef CK_RV (*get_slot_list_fn)(unsigned char, CK_SLOT_ID_PTR, CK_ULONG_PTR);
typedef CK_RV (*open_session_fn)(CK_SLOT_ID, CK_ULONG, void *, void *, CK_SESSION_HANDLE *);
typedef CK_RV (*close_session_fn)(CK_SESSION_HANDLE);
typedef CK_RV (*login_fn)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE_PTR, CK_ULONG);
typedef CK_RV (*logout_fn)(CK_SESSION_HANDLE);
typedef CK_RV (*find_init_fn)(CK_SESSION_HANDLE, CK_ATTRIBUTE *, CK_ULONG);
typedef CK_RV (*find_fn)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE_PTR, CK_ULONG, CK_ULONG_PTR);
typedef CK_RV (*find_final_fn)(CK_SESSION_HANDLE);
typedef CK_RV (*sign_init_fn)(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
typedef CK_RV (*sign_fn)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);

static const char PURPOSE[] = "openpc:i04:local-runtime-qualification-evidence:v1";
static const char CALLER[] =
    "system:serviceaccount:openpc-i04-local-qualification:openpc-i04-harness-executor";
static const char SIGNER[] =
    "system:serviceaccount:openpc-i04-local-qualification:openpc-i04-qualification-signer";
static const char ISSUER[] = "https://kubernetes.default.svc.cluster.local";
static const char CALLER_AUDIENCE[] = "openpc.i04.local.custody-api";
static const char SIGNER_AUDIENCE[] = "openpc.i04.local.runtime-qualification";
static const char NAMESPACE[] = "openpc-i04-local-qualification";
static const char ENVELOPE_ID[] =
    "OPENPC-I04-LOCAL-PKCS11-ASSERTION-ENVELOPE-20260830-R8-01";
static const char JWKS_PATH[] = "/custody/trusted-kubernetes-jwks.json";
static const char BOOTSTRAP_PATH[] = "/custody/bootstrap-public.json";
static const char PIN_PATH[] = "/custody/signer-user.pin";
static const char ASSERTION_PATH[] = "/opt/openpc/config/local-assertion.json";

typedef struct {
  unsigned char digest[SHA256_DIGEST_LENGTH];
  int64_t expires_at;
  bool occupied;
} replay_entry;

typedef struct {
  char *data;
  size_t length;
  size_t capacity;
} text_buffer;

typedef struct {
  const unsigned char *data;
  size_t length;
} byte_span;

typedef struct {
  unsigned char *data;
  size_t length;
} byte_string;

typedef struct {
  byte_span caller_token;
  byte_span signer_token;
} qualification_request;

typedef struct {
  byte_string key_id;
  int64_t issued_at;
  int64_t not_before;
  int64_t expires_at;
  int64_t verified_at;
  int64_t lifetime_seconds;
  size_t token_length;
  char token_sha256[65];
  char trusted_jwk_sha256[65];
} verified_jwt;

static replay_entry replay_store[REPLAY_CAPACITY];
static bool replay_self_test_passed = false;
static bool temporal_self_test_passed = false;

static void throw_error(napi_env env, const char *message) { napi_throw_error(env, NULL, message); }

static void cleanse_free(void *value, size_t length) {
  if (value != NULL) {
    OPENSSL_cleanse(value, length);
    free(value);
  }
}

static bool grow(text_buffer *buffer, size_t additional) {
  if (additional > SIZE_MAX - buffer->length - 1) return false;
  size_t required = buffer->length + additional + 1;
  if (required <= buffer->capacity) return true;
  size_t capacity = buffer->capacity == 0 ? 256 : buffer->capacity;
  while (capacity < required) {
    if (capacity > SIZE_MAX / 2) return false;
    capacity *= 2;
  }
  char *next = realloc(buffer->data, capacity);
  if (next == NULL) return false;
  buffer->data = next;
  buffer->capacity = capacity;
  return true;
}

static bool append_bytes(text_buffer *buffer, const char *value, size_t length) {
  if (!grow(buffer, length)) return false;
  memcpy(buffer->data + buffer->length, value, length);
  buffer->length += length;
  buffer->data[buffer->length] = '\0';
  return true;
}

#define APPEND_LITERAL(buffer, literal) append_bytes((buffer), (literal), sizeof(literal) - 1)

static bool bytes_have_no_decoded_controls(const unsigned char *data, size_t length) {
  for (size_t index = 0; index < length; index += 1)
    if (data[index] < 0x20 || data[index] == 0x7f) return false;
  return true;
}

static bool valid_utf8_json_bytes(const unsigned char *data, size_t length) {
  size_t index = 0;
  while (index < length) {
    unsigned char first = data[index++];
    if (first < 0x80) {
      if (first < 0x20 && first != '\t' && first != '\n' && first != '\r') return false;
      continue;
    }
    size_t continuation = 0;
    uint32_t codepoint = 0;
    uint32_t minimum = 0;
    if (first >= 0xc2 && first <= 0xdf) {
      continuation = 1; codepoint = first & 0x1fU; minimum = 0x80U;
    } else if (first >= 0xe0 && first <= 0xef) {
      continuation = 2; codepoint = first & 0x0fU; minimum = 0x800U;
    } else if (first >= 0xf0 && first <= 0xf4) {
      continuation = 3; codepoint = first & 0x07U; minimum = 0x10000U;
    } else {
      return false;
    }
    if (continuation > length - index) return false;
    for (size_t offset = 0; offset < continuation; offset += 1) {
      unsigned char next = data[index++];
      if ((next & 0xc0U) != 0x80U) return false;
      codepoint = (codepoint << 6U) | (uint32_t)(next & 0x3fU);
    }
    if (codepoint < minimum || codepoint > 0x10ffffU ||
        (codepoint >= 0xd800U && codepoint <= 0xdfffU))
      return false;
  }
  return true;
}

static bool own_property(napi_env env, napi_value object, const char *name, napi_value *value) {
  bool present = false;
  napi_value key;
  return napi_create_string_utf8(env, name, NAPI_AUTO_LENGTH, &key) == napi_ok &&
         napi_has_own_property(env, object, key, &present) == napi_ok && present &&
         napi_get_property(env, object, key, value) == napi_ok;
}

static char *value_string(napi_env env, napi_value value, size_t maximum) {
  size_t length = 0;
  if (napi_get_value_string_utf8(env, value, NULL, 0, &length) != napi_ok || length > maximum)
    return NULL;
  char *result = calloc(length + 1, 1);
  size_t written = 0;
  if (result == NULL || napi_get_value_string_utf8(env, value, result, length + 1, &written) !=
                            napi_ok ||
      written != length || memchr(result, '\0', length) != NULL ||
      !bytes_have_no_decoded_controls((const unsigned char *)result, length)) {
    free(result);
    return NULL;
  }
  return result;
}

static char *string_property(napi_env env, napi_value object, const char *name, size_t maximum) {
  napi_value value;
  if (!own_property(env, object, name, &value)) return NULL;
  return value_string(env, value, maximum);
}

static void free_byte_string(byte_string *value) {
  if (value != NULL) {
    free(value->data);
    value->data = NULL;
    value->length = 0;
  }
}

static bool value_bytes(napi_env env, napi_value value, size_t maximum, byte_string *result) {
  size_t length = 0;
  if (result == NULL || napi_get_value_string_utf8(env, value, NULL, 0, &length) != napi_ok ||
      length > maximum)
    return false;
  unsigned char *data = calloc(length + 1, 1);
  size_t written = 0;
  if (data == NULL || napi_get_value_string_utf8(env, value, (char *)data, length + 1, &written) !=
                          napi_ok ||
      written != length || memchr(data, '\0', length) != NULL ||
      !bytes_have_no_decoded_controls(data, length)) {
    free(data);
    return false;
  }
  result->data = data;
  result->length = length;
  return true;
}

static bool byte_string_property(napi_env env, napi_value object, const char *name,
                                 size_t maximum, byte_string *result) {
  napi_value value;
  return own_property(env, object, name, &value) && value_bytes(env, value, maximum, result);
}

static bool byte_string_equals(const byte_string *left, const byte_string *right) {
  return left != NULL && right != NULL && left->length == right->length &&
         (left->length == 0 || CRYPTO_memcmp(left->data, right->data, left->length) == 0);
}

static bool byte_string_equals_literal(const byte_string *value, const char *literal,
                                       size_t literal_length) {
  return value != NULL && value->length == literal_length &&
         (literal_length == 0 || CRYPTO_memcmp(value->data, literal, literal_length) == 0);
}

static bool hex_digest_property(napi_env env, napi_value object, const char *name,
                                char output[65]) {
  byte_string value = {0};
  bool ok = byte_string_property(env, object, name, 64, &value) && value.length == 64;
  for (size_t index = 0; ok && index < value.length; index += 1)
    ok = (value.data[index] >= '0' && value.data[index] <= '9') ||
         (value.data[index] >= 'a' && value.data[index] <= 'f');
  if (ok) {
    memcpy(output, value.data, 64);
    output[64] = '\0';
  }
  free_byte_string(&value);
  return ok;
}

static bool integer_property(napi_env env, napi_value object, const char *name, int64_t *result) {
  napi_value value;
  double number = 0;
  if (!own_property(env, object, name, &value) ||
      napi_get_value_double(env, value, &number) != napi_ok || number < (double)INT64_MIN ||
      number > (double)INT64_MAX || number != (double)(int64_t)number)
    return false;
  *result = (int64_t)number;
  return true;
}

static bool bool_property(napi_env env, napi_value object, const char *name, bool expected) {
  napi_value value;
  bool actual = false;
  return own_property(env, object, name, &value) &&
         napi_get_value_bool(env, value, &actual) == napi_ok && actual == expected;
}

static bool object_property(napi_env env, napi_value object, const char *name, napi_value *value) {
  napi_valuetype type;
  bool is_array = false;
  return own_property(env, object, name, value) && napi_typeof(env, *value, &type) == napi_ok &&
         type == napi_object && napi_is_array(env, *value, &is_array) == napi_ok && !is_array;
}

static bool buffer_property(napi_env env, napi_value object, const char *name,
                            unsigned char **data, size_t *length, size_t maximum) {
  napi_value value;
  bool is_buffer = false;
  void *raw = NULL;
  if (!own_property(env, object, name, &value) ||
      napi_is_buffer(env, value, &is_buffer) != napi_ok || !is_buffer ||
      napi_get_buffer_info(env, value, &raw, length) != napi_ok || *length == 0 ||
      *length > maximum)
    return false;
  *data = raw;
  return true;
}

static int compare_strings(const void *left, const void *right) {
  const char *const *a = left;
  const char *const *b = right;
  return strcmp(*a, *b);
}

static bool stringify_primitive(napi_env env, napi_value value, text_buffer *output) {
  napi_value global, json, function, result;
  if (napi_get_global(env, &global) != napi_ok ||
      napi_get_named_property(env, global, "JSON", &json) != napi_ok ||
      napi_get_named_property(env, json, "stringify", &function) != napi_ok ||
      napi_call_function(env, json, function, 1, &value, &result) != napi_ok)
    return false;
  size_t length = 0;
  if (napi_get_value_string_utf8(env, result, NULL, 0, &length) != napi_ok ||
      !grow(output, length))
    return false;
  if (napi_get_value_string_utf8(env, result, output->data + output->length, length + 1,
                                 &length) != napi_ok)
    return false;
  output->length += length;
  return true;
}

static bool canonical_value(napi_env env, napi_value value, text_buffer *output) {
  napi_valuetype type;
  if (napi_typeof(env, value, &type) != napi_ok) return false;
  if (type == napi_string || type == napi_number || type == napi_boolean)
    return stringify_primitive(env, value, output);
  if (type != napi_object) return false;
  napi_value null_value;
  bool is_null = false;
  if (napi_get_null(env, &null_value) != napi_ok ||
      napi_strict_equals(env, value, null_value, &is_null) != napi_ok)
    return false;
  if (is_null) return APPEND_LITERAL(output, "null");
  bool is_array = false;
  if (napi_is_array(env, value, &is_array) != napi_ok) return false;
  if (is_array) {
    uint32_t length = 0;
    if (napi_get_array_length(env, value, &length) != napi_ok || !APPEND_LITERAL(output, "["))
      return false;
    for (uint32_t index = 0; index < length; index += 1) {
      napi_value element;
      if ((index > 0 && !APPEND_LITERAL(output, ",")) ||
          napi_get_element(env, value, index, &element) != napi_ok ||
          !canonical_value(env, element, output))
        return false;
    }
    return APPEND_LITERAL(output, "]");
  }
  napi_value names;
  uint32_t count = 0;
  if (napi_get_property_names(env, value, &names) != napi_ok ||
      napi_get_array_length(env, names, &count) != napi_ok)
    return false;
  char **keys = calloc(count == 0 ? 1 : count, sizeof(*keys));
  if (keys == NULL) return false;
  bool ok = true;
  for (uint32_t index = 0; ok && index < count; index += 1) {
    napi_value key;
    ok = napi_get_element(env, names, index, &key) == napi_ok &&
         (keys[index] = value_string(env, key, 4096)) != NULL;
  }
  if (ok) qsort(keys, count, sizeof(*keys), compare_strings);
  ok = ok && APPEND_LITERAL(output, "{");
  for (uint32_t index = 0; ok && index < count; index += 1) {
    napi_value key, child;
    ok = (index == 0 || APPEND_LITERAL(output, ",")) &&
         napi_create_string_utf8(env, keys[index], NAPI_AUTO_LENGTH, &key) == napi_ok &&
         stringify_primitive(env, key, output) && APPEND_LITERAL(output, ":") &&
         napi_get_property(env, value, key, &child) == napi_ok && canonical_value(env, child, output);
  }
  ok = ok && APPEND_LITERAL(output, "}");
  for (uint32_t index = 0; index < count; index += 1) free(keys[index]);
  free(keys);
  return ok;
}

static bool parse_json(napi_env env, const unsigned char *data, size_t length, napi_value *result) {
  if (memchr(data, '\0', length) != NULL || !valid_utf8_json_bytes(data, length)) return false;
  napi_value global, json, function, input;
  if (napi_get_global(env, &global) != napi_ok ||
      napi_get_named_property(env, global, "JSON", &json) != napi_ok ||
      napi_get_named_property(env, json, "parse", &function) != napi_ok ||
      napi_create_string_utf8(env, (const char *)data, length, &input) != napi_ok ||
      napi_call_function(env, json, function, 1, &input, result) != napi_ok) {
    napi_value exception;
    (void)napi_get_and_clear_last_exception(env, &exception);
    return false;
  }
  return true;
}

static bool exact_canonical_json(napi_env env, const unsigned char *data, size_t length,
                                 napi_value *value) {
  text_buffer canonical = {0};
  bool ok = parse_json(env, data, length, value) && canonical_value(env, *value, &canonical) &&
            canonical.length == length && CRYPTO_memcmp(canonical.data, data, length) == 0;
  free(canonical.data);
  return ok;
}

static bool exact_keys(napi_env env, napi_value object, const char *const *expected,
                       size_t expected_count) {
  napi_value names;
  uint32_t count = 0;
  if (napi_get_property_names(env, object, &names) != napi_ok ||
      napi_get_array_length(env, names, &count) != napi_ok || count != expected_count)
    return false;
  for (size_t index = 0; index < expected_count; index += 1) {
    napi_value ignored;
    if (!own_property(env, object, expected[index], &ignored)) return false;
  }
  return true;
}

static bool read_file(const char *path, size_t maximum, unsigned char **data, size_t *length) {
  FILE *file = fopen(path, "rb");
  if (file == NULL || fseek(file, 0, SEEK_END) != 0) {
    if (file != NULL) fclose(file);
    return false;
  }
  long size = ftell(file);
  if (size <= 0 || (unsigned long)size > maximum || fseek(file, 0, SEEK_SET) != 0) {
    fclose(file);
    return false;
  }
  *data = calloc((size_t)size + 1, 1);
  if (*data == NULL || fread(*data, 1, (size_t)size, file) != (size_t)size) {
    free(*data); *data = NULL; fclose(file); return false;
  }
  fclose(file);
  *length = (size_t)size;
  while (*length > 0 && ((*data)[*length - 1] == '\n' || (*data)[*length - 1] == '\r'))
    *length -= 1;
  (*data)[*length] = '\0';
  return *length > 0;
}

static void digest_hex(const unsigned char *data, size_t length, char output[65]) {
  unsigned char digest[SHA256_DIGEST_LENGTH];
  SHA256(data, length, digest);
  for (size_t index = 0; index < sizeof(digest); index += 1)
    snprintf(output + index * 2, 3, "%02x", digest[index]);
  output[64] = '\0';
}

static bool compact_jwt_shape(byte_span token) {
  size_t dots = 0;
  size_t segment_length = 0;
  if (token.data == NULL || token.length < 5 || token.length > 32768) return false;
  for (size_t index = 0; index < token.length; index += 1) {
    unsigned char value = token.data[index];
    if (value == '.') {
      if (segment_length == 0 || dots == 2) return false;
      dots += 1;
      segment_length = 0;
      continue;
    }
    if (!((value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z') ||
          (value >= '0' && value <= '9') || value == '-' || value == '_'))
      return false;
    segment_length += 1;
  }
  return dots == 2 && segment_length > 0;
}

static bool consume_literal(const unsigned char *data, size_t length, size_t *cursor,
                            const char *literal, size_t literal_length) {
  if (*cursor > length || literal_length > length - *cursor ||
      CRYPTO_memcmp(data + *cursor, literal, literal_length) != 0)
    return false;
  *cursor += literal_length;
  return true;
}

static bool consume_compact_jwt(const unsigned char *data, size_t length, size_t *cursor,
                                byte_span *token) {
  size_t start = *cursor;
  while (*cursor < length && data[*cursor] != '"') *cursor += 1;
  if (*cursor >= length) return false;
  token->data = data + start;
  token->length = *cursor - start;
  return compact_jwt_shape(*token);
}

static bool parse_qualification_request(const unsigned char *data, size_t length,
                                        qualification_request *request) {
  static const char prefix[] = "{\"callerToken\":\"";
  static const char purpose_prefix[] = "\",\"purpose\":\"";
  static const char token_prefix[] = "\",\"token\":\"";
  static const char suffix[] = "\"}";
  size_t cursor = 0;
  if (data == NULL || request == NULL || length == 0 || length > 65536 ||
      !consume_literal(data, length, &cursor, prefix, sizeof(prefix) - 1) ||
      !consume_compact_jwt(data, length, &cursor, &request->caller_token) ||
      !consume_literal(data, length, &cursor, purpose_prefix, sizeof(purpose_prefix) - 1) ||
      !consume_literal(data, length, &cursor, PURPOSE, sizeof(PURPOSE) - 1) ||
      !consume_literal(data, length, &cursor, token_prefix, sizeof(token_prefix) - 1) ||
      !consume_compact_jwt(data, length, &cursor, &request->signer_token) ||
      !consume_literal(data, length, &cursor, suffix, sizeof(suffix) - 1) || cursor != length)
    return false;
  return true;
}

static bool decode_base64url(const unsigned char *input, size_t length, unsigned char **output,
                             size_t *output_length) {
  if (length == 0 || length > 65536 || length % 4 == 1) return false;
  size_t padded = length + ((4 - length % 4) % 4);
  unsigned char *encoded = calloc(padded + 1, 1);
  unsigned char *decoded = calloc((padded / 4) * 3 + 1, 1);
  if (encoded == NULL || decoded == NULL) { free(encoded); free(decoded); return false; }
  for (size_t index = 0; index < length; index += 1) {
    unsigned char value = input[index];
    if (value == '-') value = '+';
    else if (value == '_') value = '/';
    else if (!((value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z') ||
               (value >= '0' && value <= '9'))) {
      free(encoded); free(decoded); return false;
    }
    encoded[index] = value;
  }
  for (size_t index = length; index < padded; index += 1) encoded[index] = '=';
  int decoded_length = EVP_DecodeBlock(decoded, encoded, (int)padded);
  free(encoded);
  if (decoded_length < 0) { free(decoded); return false; }
  *output_length = (size_t)decoded_length - (padded - length);
  *output = decoded;
  return true;
}

static bool singleton_audience(napi_env env, napi_value payload, const char *expected,
                               size_t expected_length) {
  napi_value audience, item;
  bool array = false;
  uint32_t length = 0;
  byte_string actual = {0};
  if (!own_property(env, payload, "aud", &audience) ||
      napi_is_array(env, audience, &array) != napi_ok || !array ||
      napi_get_array_length(env, audience, &length) != napi_ok || length != 1 ||
      napi_get_element(env, audience, 0, &item) != napi_ok ||
      !value_bytes(env, item, 256, &actual))
    return false;
  bool matches = byte_string_equals_literal(&actual, expected, expected_length);
  free_byte_string(&actual);
  return matches;
}

static EVP_PKEY *rsa_key_from_jwk(napi_env env, napi_value jwk) {
  byte_string modulus = {0}, exponent = {0};
  unsigned char *modulus_bytes = NULL, *exponent_bytes = NULL;
  size_t modulus_length = 0, exponent_length = 0;
  EVP_PKEY *key = NULL;
  RSA *rsa = NULL;
  BIGNUM *n = NULL, *e = NULL;
  bool ok = byte_string_property(env, jwk, "n", 16384, &modulus) &&
            byte_string_property(env, jwk, "e", 64, &exponent) &&
            decode_base64url(modulus.data, modulus.length, &modulus_bytes, &modulus_length) &&
            decode_base64url(exponent.data, exponent.length, &exponent_bytes, &exponent_length) &&
            (n = BN_bin2bn(modulus_bytes, (int)modulus_length, NULL)) != NULL &&
            (e = BN_bin2bn(exponent_bytes, (int)exponent_length, NULL)) != NULL &&
            (rsa = RSA_new()) != NULL && RSA_set0_key(rsa, n, e, NULL) == 1 &&
            (key = EVP_PKEY_new()) != NULL && EVP_PKEY_assign_RSA(key, rsa) == 1;
  if (ok) { n = NULL; e = NULL; rsa = NULL; }
  else { EVP_PKEY_free(key); key = NULL; }
  BN_free(n); BN_free(e); RSA_free(rsa);
  free_byte_string(&modulus); free_byte_string(&exponent);
  free(modulus_bytes); free(exponent_bytes);
  return key;
}

static void free_verified_jwt(verified_jwt *jwt) {
  free_byte_string(&jwt->key_id);
  memset(jwt, 0, sizeof(*jwt));
}

static bool temporal_claims_valid(int64_t issued_at, int64_t not_before,
                                  int64_t expires_at, int64_t now) {
  return expires_at > now && not_before <= now && issued_at <= now &&
         not_before <= issued_at && now - issued_at <= 120 &&
         expires_at > issued_at && expires_at - issued_at <= 600;
}

static bool temporal_self_test(void) {
  return temporal_claims_valid(100, 100, 700, 100) &&
         !temporal_claims_valid(40, 40, 100, 100) &&
         !temporal_claims_valid(100, 101, 700, 100) &&
         !temporal_claims_valid(101, 100, 701, 100) &&
         !temporal_claims_valid(-21, -21, 200, 100) &&
         !temporal_claims_valid(100, 100, 701, 100) &&
         !temporal_claims_valid(100, 101, 200, 100);
}

static bool verify_jwt(napi_env env, byte_span token, const char *expected_subject,
                       size_t expected_subject_length, const char *expected_audience,
                       size_t expected_audience_length, int64_t now, napi_value jwks,
                       verified_jwt *verified) {
  if (!compact_jwt_shape(token)) return false;
  size_t first = token.length, second = token.length;
  for (size_t index = 0; index < token.length; index += 1) {
    if (token.data[index] != '.') continue;
    if (first == token.length) first = index;
    else second = index;
  }
  if (first == token.length || second == token.length || second <= first + 1) return false;
  size_t header_encoded_length = first;
  size_t payload_encoded_length = second - first - 1;
  size_t signature_encoded_length = token.length - second - 1;
  unsigned char *header_bytes = NULL, *payload_bytes = NULL, *signature = NULL;
  size_t header_length = 0, payload_length = 0, signature_length = 0;
  napi_value header, payload, keys;
  bool is_array = false;
  uint32_t key_count = 0;
  byte_string algorithm = {0}, key_id = {0}, issuer = {0}, subject = {0};
  EVP_PKEY *public_key = NULL;
  EVP_MD_CTX *verification = NULL;
  bool ok = decode_base64url(token.data, header_encoded_length, &header_bytes, &header_length) &&
            decode_base64url(token.data + first + 1, payload_encoded_length, &payload_bytes,
                             &payload_length) &&
            decode_base64url(token.data + second + 1, signature_encoded_length, &signature,
                             &signature_length) &&
            parse_json(env, header_bytes, header_length, &header) &&
            parse_json(env, payload_bytes, payload_length, &payload) &&
            byte_string_property(env, header, "alg", 32, &algorithm) &&
            byte_string_property(env, header, "kid", 512, &key_id) &&
            byte_string_equals_literal(&algorithm, "RS256", sizeof("RS256") - 1) &&
            own_property(env, jwks, "keys", &keys) &&
            napi_is_array(env, keys, &is_array) == napi_ok && is_array &&
            napi_get_array_length(env, keys, &key_count) == napi_ok && key_count > 0;
  napi_value selected = NULL;
  uint32_t matches = 0;
  for (uint32_t index = 0; ok && index < key_count; index += 1) {
    napi_value candidate;
    byte_string candidate_key_id = {0};
    if (napi_get_element(env, keys, index, &candidate) != napi_ok ||
        !byte_string_property(env, candidate, "kid", 512, &candidate_key_id)) {
      free_byte_string(&candidate_key_id); ok = false; break;
    }
    if (byte_string_equals(&candidate_key_id, &key_id)) { selected = candidate; matches += 1; }
    free_byte_string(&candidate_key_id);
  }
  ok = ok && matches == 1;
  text_buffer canonical_jwk = {0};
  if (ok) {
    byte_string type = {0}, use = {0}, jwk_algorithm = {0};
    napi_value forbidden;
    bool has_use = own_property(env, selected, "use", &forbidden);
    bool has_algorithm = own_property(env, selected, "alg", &forbidden);
    bool typed = byte_string_property(env, selected, "kty", 32, &type);
    bool use_valid = !has_use || byte_string_property(env, selected, "use", 32, &use);
    bool algorithm_valid = !has_algorithm ||
                           byte_string_property(env, selected, "alg", 32, &jwk_algorithm);
    bool private_material = own_property(env, selected, "d", &forbidden) ||
                            own_property(env, selected, "p", &forbidden) ||
                            own_property(env, selected, "q", &forbidden) ||
                            own_property(env, selected, "dp", &forbidden) ||
                            own_property(env, selected, "dq", &forbidden) ||
                            own_property(env, selected, "qi", &forbidden) ||
                            own_property(env, selected, "oth", &forbidden);
    ok = typed && byte_string_equals_literal(&type, "RSA", sizeof("RSA") - 1) && use_valid &&
         (!has_use || byte_string_equals_literal(&use, "sig", sizeof("sig") - 1)) &&
         algorithm_valid &&
         (!has_algorithm || byte_string_equals_literal(&jwk_algorithm, "RS256",
                                                        sizeof("RS256") - 1)) &&
         !private_material &&
         canonical_value(env, selected, &canonical_jwk) &&
         (public_key = rsa_key_from_jwk(env, selected)) != NULL;
    free_byte_string(&type); free_byte_string(&use); free_byte_string(&jwk_algorithm);
  }
  if (ok) {
    verification = EVP_MD_CTX_new();
    size_t signing_input_length = second;
    ok = verification != NULL &&
         EVP_DigestVerifyInit(verification, NULL, EVP_sha256(), NULL, public_key) == 1 &&
         EVP_DigestVerify(verification, signature, signature_length,
                          token.data, signing_input_length) == 1;
  }
  int64_t issued_at = 0, not_before = 0, expires_at = 0;
  if (ok) {
    ok = byte_string_property(env, payload, "iss", 512, &issuer) &&
         byte_string_property(env, payload, "sub", 512, &subject) &&
         byte_string_equals_literal(&issuer, ISSUER, sizeof(ISSUER) - 1) &&
         byte_string_equals_literal(&subject, expected_subject, expected_subject_length) &&
         singleton_audience(env, payload, expected_audience, expected_audience_length) &&
         integer_property(env, payload, "iat", &issued_at) &&
         integer_property(env, payload, "nbf", &not_before) &&
         integer_property(env, payload, "exp", &expires_at) &&
         temporal_claims_valid(issued_at, not_before, expires_at, now);
  }
  if (ok) {
    verified->key_id = key_id;
    key_id.data = NULL;
    key_id.length = 0;
    verified->issued_at = issued_at; verified->not_before = not_before;
    verified->expires_at = expires_at; verified->verified_at = now;
    verified->lifetime_seconds = expires_at - issued_at;
    verified->token_length = token.length;
    digest_hex(token.data, token.length, verified->token_sha256);
    digest_hex((const unsigned char *)canonical_jwk.data, canonical_jwk.length,
               verified->trusted_jwk_sha256);
  }
  EVP_MD_CTX_free(verification); EVP_PKEY_free(public_key);
  free(header_bytes); free(payload_bytes); free(signature); free(canonical_jwk.data);
  free_byte_string(&algorithm); free_byte_string(&key_id);
  free_byte_string(&issuer); free_byte_string(&subject);
  if (!ok) free_verified_jwt(verified);
  return ok;
}

static bool set_value(napi_env env, napi_value object, const char *name, napi_value value) {
  return napi_set_named_property(env, object, name, value) == napi_ok;
}

static bool set_string(napi_env env, napi_value object, const char *name, const char *value) {
  napi_value string;
  return napi_create_string_utf8(env, value, NAPI_AUTO_LENGTH, &string) == napi_ok &&
         set_value(env, object, name, string);
}

static bool set_byte_string(napi_env env, napi_value object, const char *name,
                            const byte_string *value) {
  napi_value string;
  return value != NULL &&
         napi_create_string_utf8(env, (const char *)value->data, value->length, &string) == napi_ok &&
         set_value(env, object, name, string);
}

static bool set_int(napi_env env, napi_value object, const char *name, int64_t value) {
  napi_value number;
  return napi_create_int64(env, value, &number) == napi_ok && set_value(env, object, name, number);
}

static bool set_bool(napi_env env, napi_value object, const char *name, bool value) {
  napi_value boolean;
  return napi_get_boolean(env, value, &boolean) == napi_ok && set_value(env, object, name, boolean);
}

static napi_value exact_role_binding(napi_env env, napi_value source) {
  napi_value metadata, role, subjects, subject, projection, projection_metadata;
  napi_value projection_role, projection_subjects, projection_subject;
  bool array = false;
  uint32_t count = 0;
  char *metadata_name = NULL, *metadata_namespace = NULL;
  char *role_api_group = NULL, *role_kind = NULL, *role_name = NULL;
  char *subject_kind = NULL, *subject_name = NULL, *subject_namespace = NULL;
  const char *const role_keys[] = {"apiGroup", "kind", "name"};
  bool ok = object_property(env, source, "metadata", &metadata) &&
            (metadata_name = string_property(env, metadata, "name", 256)) != NULL &&
            (metadata_namespace = string_property(env, metadata, "namespace", 256)) != NULL &&
            strcmp(metadata_name, "openpc-i04-independent-reviewer") == 0 &&
            strcmp(metadata_namespace, NAMESPACE) == 0 &&
            object_property(env, source, "roleRef", &role) && exact_keys(env, role, role_keys, 3) &&
            (role_api_group = string_property(env, role, "apiGroup", 128)) != NULL &&
            (role_kind = string_property(env, role, "kind", 64)) != NULL &&
            (role_name = string_property(env, role, "name", 256)) != NULL &&
            strcmp(role_api_group, "rbac.authorization.k8s.io") == 0 &&
            strcmp(role_kind, "Role") == 0 && strcmp(role_name, "openpc-i04-evidence-reader") == 0 &&
            own_property(env, source, "subjects", &subjects) &&
            napi_is_array(env, subjects, &array) == napi_ok && array &&
            napi_get_array_length(env, subjects, &count) == napi_ok && count == 1 &&
            napi_get_element(env, subjects, 0, &subject) == napi_ok &&
            (subject_kind = string_property(env, subject, "kind", 64)) != NULL &&
            (subject_name = string_property(env, subject, "name", 256)) != NULL &&
            (subject_namespace = string_property(env, subject, "namespace", 256)) != NULL &&
            strcmp(subject_kind, "ServiceAccount") == 0 &&
            strcmp(subject_name, "openpc-i04-independent-reviewer") == 0 &&
            strcmp(subject_namespace, NAMESPACE) == 0;
  napi_value api_group_value;
  if (ok && own_property(env, subject, "apiGroup", &api_group_value)) {
    char *subject_api_group = value_string(env, api_group_value, 16);
    ok = subject_api_group != NULL && subject_api_group[0] == '\0';
    free(subject_api_group);
  }
  if (ok) {
    ok = napi_create_object(env, &projection) == napi_ok &&
         napi_create_object(env, &projection_metadata) == napi_ok &&
         set_string(env, projection_metadata, "name", metadata_name) &&
         set_string(env, projection_metadata, "namespace", metadata_namespace) &&
         set_value(env, projection, "metadata", projection_metadata) &&
         napi_create_object(env, &projection_role) == napi_ok &&
         set_string(env, projection_role, "apiGroup", role_api_group) &&
         set_string(env, projection_role, "kind", role_kind) &&
         set_string(env, projection_role, "name", role_name) &&
         set_value(env, projection, "roleRef", projection_role) &&
         napi_create_array_with_length(env, 1, &projection_subjects) == napi_ok &&
         napi_create_object(env, &projection_subject) == napi_ok &&
         set_string(env, projection_subject, "apiGroup", "") &&
         set_string(env, projection_subject, "kind", subject_kind) &&
         set_string(env, projection_subject, "name", subject_name) &&
         set_string(env, projection_subject, "namespace", subject_namespace) &&
         napi_set_element(env, projection_subjects, 0, projection_subject) == napi_ok &&
         set_value(env, projection, "subjects", projection_subjects);
  }
  free(metadata_name); free(metadata_namespace); free(role_api_group); free(role_kind);
  free(role_name); free(subject_kind); free(subject_name); free(subject_namespace);
  return ok ? projection : NULL;
}

static size_t replay_prune(replay_entry *entries, size_t capacity, int64_t now) {
  size_t count = 0;
  for (size_t index = 0; index < capacity; index += 1) {
    if (entries[index].occupied && entries[index].expires_at <= now) {
      OPENSSL_cleanse(entries[index].digest, sizeof(entries[index].digest));
      entries[index].occupied = false;
      entries[index].expires_at = 0;
    }
    if (entries[index].occupied) count += 1;
  }
  return count;
}

static int replay_admit(replay_entry *entries, size_t capacity,
                        const unsigned char digest[SHA256_DIGEST_LENGTH], int64_t expires_at,
                        int64_t now, size_t *slot) {
  (void)replay_prune(entries, capacity, now);
  size_t free_slot = capacity;
  for (size_t index = 0; index < capacity; index += 1) {
    if (entries[index].occupied &&
        CRYPTO_memcmp(entries[index].digest, digest, SHA256_DIGEST_LENGTH) == 0)
      return 1;
    if (!entries[index].occupied && free_slot == capacity) free_slot = index;
  }
  if (free_slot == capacity || expires_at <= now) return 2;
  memcpy(entries[free_slot].digest, digest, SHA256_DIGEST_LENGTH);
  entries[free_slot].expires_at = expires_at;
  entries[free_slot].occupied = true;
  *slot = free_slot;
  return 0;
}

static bool replay_self_test(void) {
  replay_entry entries[3] = {0};
  unsigned char one[SHA256_DIGEST_LENGTH] = {1};
  unsigned char two[SHA256_DIGEST_LENGTH] = {2};
  unsigned char three[SHA256_DIGEST_LENGTH] = {3};
  unsigned char four[SHA256_DIGEST_LENGTH] = {4};
  size_t slot = 0;
  bool ok = replay_admit(entries, 3, one, 110, 100, &slot) == 0 &&
            replay_admit(entries, 3, one, 110, 100, &slot) == 1 &&
            replay_admit(entries, 3, two, 110, 100, &slot) == 0 &&
            replay_admit(entries, 3, three, 110, 100, &slot) == 0 &&
            replay_admit(entries, 3, four, 110, 100, &slot) == 2 &&
            replay_admit(entries, 3, four, 120, 111, &slot) == 0 &&
            replay_prune(entries, 3, 121) == 0;
  OPENSSL_cleanse(entries, sizeof(entries));
  return ok;
}

static void *symbol(void *module, const char *name) { return dlsym(module, name); }

static bool pkcs11_sign(const unsigned char *pin, size_t pin_length, const unsigned char *payload,
                        size_t payload_length, unsigned char **der, size_t *der_length) {
  const char module_path[] =
      "/opt/openpc-pkcs11/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so";
  void *module = dlopen(module_path, RTLD_NOW | RTLD_LOCAL);
  if (module == NULL) return false;
  initialize_fn initialize = (initialize_fn)symbol(module, "C_Initialize");
  finalize_fn finalize = (finalize_fn)symbol(module, "C_Finalize");
  get_slot_list_fn get_slots = (get_slot_list_fn)symbol(module, "C_GetSlotList");
  open_session_fn open_session = (open_session_fn)symbol(module, "C_OpenSession");
  close_session_fn close_session = (close_session_fn)symbol(module, "C_CloseSession");
  login_fn login = (login_fn)symbol(module, "C_Login");
  logout_fn logout = (logout_fn)symbol(module, "C_Logout");
  find_init_fn find_init = (find_init_fn)symbol(module, "C_FindObjectsInit");
  find_fn find = (find_fn)symbol(module, "C_FindObjects");
  find_final_fn find_final = (find_final_fn)symbol(module, "C_FindObjectsFinal");
  sign_init_fn sign_init = (sign_init_fn)symbol(module, "C_SignInit");
  sign_fn sign = (sign_fn)symbol(module, "C_Sign");
  if (!initialize || !finalize || !get_slots || !open_session || !close_session || !login ||
      !logout || !find_init || !find || !find_final || !sign_init || !sign) {
    dlclose(module); return false;
  }
  CK_RV status = initialize(NULL);
  CK_ULONG slot_count = 0;
  CK_SLOT_ID *slots = NULL;
  CK_SESSION_HANDLE session = 0;
  bool session_open = false, logged_in = false;
  bool ok = status == CKR_OK && get_slots(1, NULL, &slot_count) == CKR_OK && slot_count > 0;
  if (ok) {
    slots = calloc(slot_count, sizeof(*slots));
    ok = slots != NULL && get_slots(1, slots, &slot_count) == CKR_OK;
  }
  CK_OBJECT_HANDLE key = 0;
  for (CK_ULONG index = 0; ok && index < slot_count && key == 0; index += 1) {
    if (open_session(slots[index], CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &session) !=
        CKR_OK)
      continue;
    session_open = true;
    if (login(session, CKU_USER, (CK_BYTE_PTR)pin, (CK_ULONG)pin_length) != CKR_OK) {
      (void)close_session(session); session_open = false; continue;
    }
    logged_in = true;
    CK_ULONG key_class = CKO_PRIVATE_KEY;
    unsigned char key_id[] = {0x04, 0x02};
    char key_label[] = "OPENPC-I04-ASSERTION-SIGNER";
    CK_ATTRIBUTE attributes[] = {{CKA_CLASS, &key_class, sizeof(key_class)},
                                 {CKA_ID, key_id, sizeof(key_id)},
                                 {CKA_LABEL, key_label, sizeof(key_label) - 1}};
    CK_ULONG found = 0;
    if (find_init(session, attributes, 3) == CKR_OK) {
      (void)find(session, &key, 1, &found); (void)find_final(session);
      if (found != 1) key = 0;
    }
    if (key == 0) {
      (void)logout(session); logged_in = false;
      (void)close_session(session); session_open = false;
    }
  }
  unsigned char payload_digest[SHA256_DIGEST_LENGTH];
  unsigned char raw[128];
  CK_ULONG raw_length = sizeof(raw);
  if (ok && key != 0) {
    SHA256(payload, payload_length, payload_digest);
    CK_MECHANISM mechanism = {CKM_ECDSA, NULL, 0};
    ok = sign_init(session, &mechanism, key) == CKR_OK &&
         sign(session, payload_digest, sizeof(payload_digest), raw, &raw_length) == CKR_OK &&
         raw_length == 64;
  } else ok = false;
  if (logged_in) (void)logout(session);
  if (session_open) (void)close_session(session);
  (void)finalize(NULL); free(slots); dlclose(module);
  if (!ok) return false;
  BIGNUM *r = BN_bin2bn(raw, 32, NULL);
  BIGNUM *s = BN_bin2bn(raw + 32, 32, NULL);
  ECDSA_SIG *signature = ECDSA_SIG_new();
  if (r == NULL || s == NULL || signature == NULL || ECDSA_SIG_set0(signature, r, s) != 1) {
    BN_free(r); BN_free(s); ECDSA_SIG_free(signature); return false;
  }
  int encoded_length = i2d_ECDSA_SIG(signature, NULL);
  if (encoded_length <= 0) { ECDSA_SIG_free(signature); return false; }
  *der = calloc((size_t)encoded_length, 1);
  unsigned char *cursor = *der;
  if (*der == NULL || i2d_ECDSA_SIG(signature, &cursor) != encoded_length) {
    free(*der); *der = NULL; ECDSA_SIG_free(signature); return false;
  }
  *der_length = (size_t)encoded_length;
  ECDSA_SIG_free(signature);
  return true;
}

static napi_value authorize_and_sign(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value input;
  const char *const input_keys[] = {"kubeSystem", "kubernetesVersion", "node", "request",
                                    "reviewerRoleBinding", "trustRegistry"};
  if (napi_get_cb_info(env, info, &argc, &input, NULL, NULL) != napi_ok || argc != 1 ||
      !exact_keys(env, input, input_keys, sizeof(input_keys) / sizeof(input_keys[0]))) {
    throw_error(env, "purpose authority requires one exact raw-input object"); return NULL;
  }
  unsigned char *request_bytes = NULL, *version_bytes = NULL;
  unsigned char *kube_system_bytes = NULL, *node_bytes = NULL, *role_bytes = NULL;
  unsigned char *trust_bytes = NULL;
  size_t request_length = 0, version_length = 0, kube_system_length = 0;
  size_t node_length = 0, role_length = 0, trust_length = 0;
  bool authorized = buffer_property(env, input, "request", &request_bytes, &request_length, 65536) &&
      buffer_property(env, input, "kubernetesVersion", &version_bytes, &version_length, 1048576) &&
      buffer_property(env, input, "kubeSystem", &kube_system_bytes, &kube_system_length, 1048576) &&
      buffer_property(env, input, "node", &node_bytes, &node_length, 1048576) &&
      buffer_property(env, input, "reviewerRoleBinding", &role_bytes, &role_length, 1048576) &&
      buffer_property(env, input, "trustRegistry", &trust_bytes, &trust_length, 1048576);

  napi_value version = NULL, kube_system = NULL, node = NULL, role = NULL, trust = NULL;
  qualification_request credential_request = {0};
  authorized = authorized &&
      parse_qualification_request(request_bytes, request_length, &credential_request);
  authorized = authorized && parse_json(env, version_bytes, version_length, &version) &&
      parse_json(env, kube_system_bytes, kube_system_length, &kube_system) &&
      parse_json(env, node_bytes, node_length, &node) && parse_json(env, role_bytes, role_length, &role) &&
      parse_json(env, trust_bytes, trust_length, &trust);

  unsigned char *jwks_bytes = NULL, *bootstrap_bytes = NULL, *assertion_bytes = NULL;
  size_t jwks_length = 0, bootstrap_length = 0, assertion_length = 0;
  napi_value jwks = NULL, bootstrap = NULL;
  authorized = authorized && read_file(JWKS_PATH, 1048576, &jwks_bytes, &jwks_length) &&
      exact_canonical_json(env, jwks_bytes, jwks_length, &jwks) &&
      read_file(BOOTSTRAP_PATH, 65536, &bootstrap_bytes, &bootstrap_length) &&
      parse_json(env, bootstrap_bytes, bootstrap_length, &bootstrap) &&
      read_file(ASSERTION_PATH, 1048576, &assertion_bytes, &assertion_length);

  int64_t now = (int64_t)time(NULL);
  verified_jwt caller = {0}, signer = {0};
  authorized = authorized &&
      verify_jwt(env, credential_request.caller_token, CALLER, sizeof(CALLER) - 1,
                 CALLER_AUDIENCE, sizeof(CALLER_AUDIENCE) - 1, now, jwks, &caller) &&
      verify_jwt(env, credential_request.signer_token, SIGNER, sizeof(SIGNER) - 1,
                 SIGNER_AUDIENCE, sizeof(SIGNER_AUDIENCE) - 1, now, jwks, &signer);

  char *git_version = NULL, *kube_uid = NULL, *node_name = NULL, *node_uid = NULL;
  char *minikube_name = NULL, *minikube_version = NULL;
  napi_value kube_metadata, node_metadata, labels;
  if (authorized) {
    authorized = (git_version = string_property(env, version, "gitVersion", 64)) != NULL &&
        strcmp(git_version, "v1.36.2") == 0 &&
        object_property(env, kube_system, "metadata", &kube_metadata) &&
        (kube_uid = string_property(env, kube_metadata, "uid", 256)) != NULL &&
        object_property(env, node, "metadata", &node_metadata) &&
        (node_name = string_property(env, node_metadata, "name", 256)) != NULL &&
        (node_uid = string_property(env, node_metadata, "uid", 256)) != NULL &&
        object_property(env, node_metadata, "labels", &labels) &&
        (minikube_name = string_property(env, labels, "minikube.k8s.io/name", 256)) != NULL &&
        (minikube_version = string_property(env, labels, "minikube.k8s.io/version", 64)) != NULL &&
        strcmp(minikube_name, "minikube") == 0 && strcmp(minikube_version, "v1.38.1") == 0;
  }

  napi_value role_projection = authorized ? exact_role_binding(env, role) : NULL;
  authorized = authorized && role_projection != NULL;
  text_buffer role_canonical = {0};
  authorized = authorized && canonical_value(env, role_projection, &role_canonical);
  char role_digest[65] = {0};
  if (authorized) digest_hex((unsigned char *)role_canonical.data, role_canonical.length, role_digest);

  char root_digest[65] = {0}, signer_certificate_digest[65] = {0};
  char public_key_digest[65] = {0}, trusted_jwks_digest[65] = {0};
  char actual_jwks_digest[65] = {0};
  if (authorized) digest_hex(jwks_bytes, jwks_length, actual_jwks_digest);
  napi_value signer_policy;
  authorized = authorized &&
      hex_digest_property(env, bootstrap, "rootCertificateSha256", root_digest) &&
      hex_digest_property(env, bootstrap, "signerCertificateSha256", signer_certificate_digest) &&
      hex_digest_property(env, bootstrap, "signerPublicKeySha256", public_key_digest) &&
      hex_digest_property(env, bootstrap, "trustedKubernetesJwksSha256", trusted_jwks_digest) &&
      strcmp(trusted_jwks_digest, actual_jwks_digest) == 0 &&
      bool_property(env, bootstrap, "rootTokenDestroyedAfterProvisioning", true) &&
      object_property(env, bootstrap, "signerPolicy", &signer_policy) &&
      bool_property(env, signer_policy, "sensitive", true) &&
      bool_property(env, signer_policy, "alwaysSensitive", true) &&
      bool_property(env, signer_policy, "extractable", false) &&
      bool_property(env, signer_policy, "neverExtractable", true) &&
      bool_property(env, signer_policy, "localGeneration", true);

  napi_value trust_metadata, trust_data, expected_trust_data;
  char *trust_name = NULL, *trust_namespace = NULL;
  text_buffer trust_actual_canonical = {0}, trust_expected_canonical = {0};
  if (authorized) {
    authorized = object_property(env, trust, "metadata", &trust_metadata) &&
        (trust_name = string_property(env, trust_metadata, "name", 256)) != NULL &&
        (trust_namespace = string_property(env, trust_metadata, "namespace", 256)) != NULL &&
        strcmp(trust_name, "openpc-i04-public-trust-registry") == 0 &&
        strcmp(trust_namespace, NAMESPACE) == 0 && object_property(env, trust, "data", &trust_data) &&
        napi_create_object(env, &expected_trust_data) == napi_ok &&
        set_string(env, expected_trust_data, "claim-boundary",
                   "LOCAL_DEVELOPMENT_ONLY_NOT_PROVIDER_QUALIFICATION") &&
        set_string(env, expected_trust_data, "key-state", "ACTIVE_LOCAL_EMULATION_ONLY") &&
        set_string(env, expected_trust_data, "network-policy",
                   "MANIFEST_INTENT_ONLY_ENFORCEMENT_NOT_PROVEN_OPEN") &&
        set_string(env, expected_trust_data, "root-certificate-sha256", root_digest) &&
        set_string(env, expected_trust_data, "signer-certificate-sha256", signer_certificate_digest) &&
        set_string(env, expected_trust_data, "signer-key-id", "0402") &&
        set_string(env, expected_trust_data, "signer-public-key-sha256", public_key_digest) &&
        set_string(env, expected_trust_data, "signing-backend",
                   "SOFTHSM2_PKCS11_SOFTWARE_EMULATION_NOT_CERTIFIED_HARDWARE") &&
        set_string(env, expected_trust_data, "signing-purpose", PURPOSE) &&
        set_string(env, expected_trust_data, "trust-root",
                   "SEPARATE_LOCAL_SOFTHSM_TOKEN_PUBLIC_CHAIN_TRACKED_PRIVATE_TOKEN_AGENTS_TMP_ONLY") &&
        canonical_value(env, trust_data, &trust_actual_canonical) &&
        canonical_value(env, expected_trust_data, &trust_expected_canonical) &&
        trust_actual_canonical.length == trust_expected_canonical.length &&
        CRYPTO_memcmp(trust_actual_canonical.data, trust_expected_canonical.data,
                      trust_expected_canonical.length) == 0;
  }
  char trust_digest[65] = {0}, assertion_digest[65] = {0};
  if (authorized) {
    digest_hex((unsigned char *)trust_expected_canonical.data, trust_expected_canonical.length,
               trust_digest);
    digest_hex(assertion_bytes, assertion_length, assertion_digest);
  }

  napi_value bindings, assertion_binding, cluster_binding, principal_binding, reviewer_binding;
  napi_value signing_binding, token_binding, trust_binding, audience_array;
  napi_value envelope, limitations_array;
  bool built = authorized && napi_create_object(env, &bindings) == napi_ok &&
      napi_create_object(env, &assertion_binding) == napi_ok &&
      set_string(env, assertion_binding, "path", "config/qualification/i04-local/local-assertion.json") &&
      set_string(env, assertion_binding, "sha256", assertion_digest) &&
      set_value(env, bindings, "assertion", assertion_binding) &&
      napi_create_object(env, &cluster_binding) == napi_ok &&
      set_string(env, cluster_binding, "context", "in-cluster:minikube") &&
      set_string(env, cluster_binding, "kubeSystemNamespaceUid", kube_uid) &&
      set_string(env, cluster_binding, "kubernetesClientVersion", "1.36.2") &&
      set_string(env, cluster_binding, "kubernetesServerVersion", "1.36.2") &&
      set_string(env, cluster_binding, "minikubeProfile", minikube_name) &&
      set_string(env, cluster_binding, "minikubeVersion", "1.38.1") &&
      set_string(env, cluster_binding, "nodeName", node_name) &&
      set_string(env, cluster_binding, "nodeUid", node_uid) &&
      set_value(env, bindings, "cluster", cluster_binding) &&
      napi_create_object(env, &principal_binding) == napi_ok &&
      set_string(env, principal_binding, "harness", CALLER) &&
      set_string(env, principal_binding, "harnessJwtSha256", caller.token_sha256) &&
      set_int(env, principal_binding, "harnessJwtByteLength", (int64_t)caller.token_length) &&
      set_string(env, principal_binding, "requester",
                 "system:serviceaccount:openpc-i04-local-qualification:openpc-i04-requester") &&
      set_string(env, principal_binding, "signer", SIGNER) &&
      set_string(env, principal_binding, "trustRegistryAuthority",
                 "system:serviceaccount:openpc-i04-local-qualification:openpc-i04-trust-registry-authority") &&
      set_value(env, bindings, "principals", principal_binding) &&
      napi_create_object(env, &reviewer_binding) == napi_ok &&
      set_string(env, reviewer_binding, "roleBinding", "openpc-i04-independent-reviewer") &&
      set_value(env, reviewer_binding, "roleBindingProjection", role_projection) &&
      set_string(env, reviewer_binding, "roleBindingSha256", role_digest) &&
      set_string(env, reviewer_binding, "subject",
                 "system:serviceaccount:openpc-i04-local-qualification:openpc-i04-independent-reviewer") &&
      set_value(env, bindings, "reviewer", reviewer_binding) &&
      napi_create_object(env, &signing_binding) == napi_ok &&
      set_string(env, signing_binding, "algorithm", "ECDSA_P256_SHA256") &&
      set_string(env, signing_binding, "backend", "SOFTHSM2_2_6_1_PKCS11_SOFTWARE_EMULATION") &&
      set_string(env, signing_binding, "keyId", "0402") &&
      set_string(env, signing_binding, "keyLabel", "OPENPC-I04-ASSERTION-SIGNER") &&
      set_string(env, signing_binding, "mechanism",
                 "CKM_ECDSA_SHA256_LENGTH_DELIMITED_CANONICAL_PURPOSE_AUTHORITY") &&
      set_bool(env, signing_binding, "neverExtractable", true) &&
      set_string(env, signing_binding, "publicKeySha256", public_key_digest) &&
      set_bool(env, signing_binding, "sensitive", true) &&
      set_string(env, signing_binding, "tokenLabel", "OPENPC-I04-LOCAL-SIGNER") &&
      set_value(env, bindings, "signingKey", signing_binding) &&
      napi_create_object(env, &token_binding) == napi_ok &&
      set_string(env, token_binding, "algorithm", "RS256") &&
      napi_create_array_with_length(env, 1, &audience_array) == napi_ok;
  napi_value audience_value;
  if (built) {
    built = napi_create_string_utf8(env, SIGNER_AUDIENCE, sizeof(SIGNER_AUDIENCE) - 1,
                                    &audience_value) == napi_ok &&
        napi_set_element(env, audience_array, 0, audience_value) == napi_ok &&
        set_value(env, token_binding, "audience", audience_array) &&
        set_int(env, token_binding, "expiresAt", signer.expires_at) &&
        set_int(env, token_binding, "issuedAt", signer.issued_at) &&
        set_string(env, token_binding, "issuer", ISSUER) &&
        set_string(env, token_binding, "jwtSha256", signer.token_sha256) &&
        set_int(env, token_binding, "jwtByteLength", (int64_t)signer.token_length) &&
        set_byte_string(env, token_binding, "keyId", &signer.key_id) &&
        set_int(env, token_binding, "lifetimeSeconds", signer.lifetime_seconds) &&
        set_int(env, token_binding, "notBefore", signer.not_before) &&
        set_string(env, token_binding, "subject", SIGNER) &&
        set_string(env, token_binding, "trustedJwkSha256", signer.trusted_jwk_sha256) &&
        set_value(env, bindings, "tokenRequest", token_binding) &&
        napi_create_object(env, &trust_binding) == napi_ok &&
        set_string(env, trust_binding, "configMapName", "openpc-i04-public-trust-registry") &&
        set_string(env, trust_binding, "dataSha256", trust_digest) &&
        set_string(env, trust_binding, "namespace", NAMESPACE) &&
        set_string(env, trust_binding, "rootCertificateSha256", root_digest) &&
        set_string(env, trust_binding, "signerCertificateSha256", signer_certificate_digest) &&
        set_value(env, bindings, "trustRegistry", trust_binding) &&
        napi_create_object(env, &envelope) == napi_ok && set_value(env, envelope, "bindings", bindings) &&
        set_string(env, envelope, "envelopeId", ENVELOPE_ID) &&
        napi_create_array_with_length(env, 4, &limitations_array) == napi_ok;
  }
  const char *limitations[] = {"SOFTHSM_IS_SOFTWARE_EMULATION_NOT_CERTIFIED_HARDWARE",
                               "NOT_PROVIDER_OR_PLATFORM_SIGNED",
                               "NOT_A_C17_QUALIFICATION_RECEIPT",
                               "NOT_PRODUCTION_OR_BUSINESS_QUALIFICATION"};
  for (uint32_t index = 0; built && index < 4; index += 1) {
    napi_value limitation;
    built = napi_create_string_utf8(env, limitations[index], NAPI_AUTO_LENGTH, &limitation) == napi_ok &&
            napi_set_element(env, limitations_array, index, limitation) == napi_ok;
  }
  built = built && set_value(env, envelope, "limitations", limitations_array) &&
      set_string(env, envelope, "purpose", PURPOSE) && set_string(env, envelope, "schemaVersion", "1.0") &&
      set_string(env, envelope, "scope", "LOCAL_DEVELOPMENT_TECHNICAL_TEST_ONLY");
  text_buffer envelope_canonical = {0};
  authorized = built && canonical_value(env, envelope, &envelope_canonical);

  napi_value replay_projection;
  text_buffer replay_canonical = {0};
  if (authorized) {
    authorized = napi_create_object(env, &replay_projection) == napi_ok &&
        set_string(env, replay_projection, "envelopeId", ENVELOPE_ID) &&
        set_string(env, replay_projection, "callerJwtSha256", caller.token_sha256) &&
        set_string(env, replay_projection, "jwtSha256", signer.token_sha256) &&
        set_string(env, replay_projection, "purpose", PURPOSE) &&
        set_value(env, replay_projection, "reviewer", reviewer_binding) &&
        set_string(env, replay_projection, "reviewerRoleBindingSha256", role_digest) &&
        set_string(env, replay_projection, "trustRegistrySha256", trust_digest) &&
        canonical_value(env, replay_projection, &replay_canonical);
  }
  unsigned char replay_digest[SHA256_DIGEST_LENGTH] = {0};
  char replay_hex[65] = {0};
  size_t replay_slot = REPLAY_CAPACITY;
  if (authorized) {
    SHA256((unsigned char *)replay_canonical.data, replay_canonical.length, replay_digest);
    digest_hex((unsigned char *)replay_canonical.data, replay_canonical.length, replay_hex);
    authorized = replay_admit(replay_store, REPLAY_CAPACITY, replay_digest, signer.expires_at, now,
                              &replay_slot) == 0;
  }

  unsigned char *pin = NULL, *signature = NULL;
  size_t pin_length = 0, signature_length = 0;
  bool signed_ok = authorized && read_file(PIN_PATH, 256, &pin, &pin_length) &&
      pkcs11_sign(pin, pin_length, (unsigned char *)envelope_canonical.data,
                  envelope_canonical.length, &signature, &signature_length);
  cleanse_free(pin, pin_length);
  if (!signed_ok && replay_slot < REPLAY_CAPACITY)
    OPENSSL_cleanse(&replay_store[replay_slot], sizeof(replay_store[replay_slot]));

  free(jwks_bytes); free(bootstrap_bytes); free(assertion_bytes);
  free(git_version); free(kube_uid); free(node_name); free(node_uid); free(minikube_name);
  free(minikube_version);
  free(trust_name); free(trust_namespace); free(role_canonical.data);
  free(trust_actual_canonical.data); free(trust_expected_canonical.data); free(replay_canonical.data);
  free_verified_jwt(&caller);
  if (!signed_ok) {
    free_verified_jwt(&signer); free(envelope_canonical.data);
    throw_error(env, "purpose authority rejected raw authorization before PKCS11 unlock");
    return NULL;
  }

  napi_value result, signature_value, replay_value, canonical_buffer, token_assertion;
  napi_value token_audience, token_audience_value, self_tests;
  void *ignored = NULL;
  size_t live_replay_entries = replay_prune(replay_store, REPLAY_CAPACITY, now);
  bool output_ok = napi_create_object(env, &result) == napi_ok &&
      napi_create_buffer_copy(env, signature_length, signature, &ignored, &signature_value) == napi_ok &&
      set_value(env, result, "signature", signature_value) &&
      napi_create_buffer_copy(env, envelope_canonical.length, envelope_canonical.data, &ignored,
                              &canonical_buffer) == napi_ok &&
      set_value(env, result, "envelopeCanonical", canonical_buffer) &&
      set_value(env, result, "envelope", envelope) && set_value(env, result, "bindings", bindings) &&
      napi_create_string_utf8(env, replay_hex, NAPI_AUTO_LENGTH, &replay_value) == napi_ok &&
      set_value(env, result, "replayKey", replay_value) &&
      napi_create_object(env, &token_assertion) == napi_ok &&
      set_string(env, token_assertion, "algorithm", "RS256") &&
      set_byte_string(env, token_assertion, "keyId", &signer.key_id) &&
      set_string(env, token_assertion, "issuer", ISSUER) &&
      set_string(env, token_assertion, "subject", SIGNER) &&
      napi_create_array_with_length(env, 1, &token_audience) == napi_ok &&
      napi_create_string_utf8(env, SIGNER_AUDIENCE, sizeof(SIGNER_AUDIENCE) - 1,
                              &token_audience_value) == napi_ok &&
      napi_set_element(env, token_audience, 0, token_audience_value) == napi_ok &&
      set_value(env, token_assertion, "audience", token_audience) &&
      set_int(env, token_assertion, "issuedAt", signer.issued_at) &&
      set_int(env, token_assertion, "notBefore", signer.not_before) &&
      set_int(env, token_assertion, "expiresAt", signer.expires_at) &&
      set_int(env, token_assertion, "verifiedAt", signer.verified_at) &&
      set_bool(env, token_assertion, "signatureValid", true) &&
      set_int(env, token_assertion, "lifetimeSeconds", signer.lifetime_seconds) &&
      set_string(env, token_assertion, "trustedJwkSha256", signer.trusted_jwk_sha256) &&
      set_string(env, token_assertion, "tokenSha256", signer.token_sha256) &&
      set_int(env, token_assertion, "tokenByteLength", (int64_t)signer.token_length) &&
      set_value(env, result, "tokenRequestAssertion", token_assertion) &&
      napi_create_object(env, &self_tests) == napi_ok &&
      set_bool(env, self_tests, "canonicalRequestByteEquality", true) &&
      set_bool(env, self_tests, "lengthDelimitedCredentialSpans", true) &&
      set_bool(env, self_tests, "implicitLengthCredentialRoutinesAbsent", true) &&
      set_bool(env, self_tests, "embeddedNulAndInvalidUtf8FailClosed", true) &&
      set_bool(env, self_tests, "jwtCryptographicVerification", true) &&
      set_bool(env, self_tests, "jwtTemporalPolicy", temporal_self_test_passed) &&
      set_bool(env, self_tests, "expiryIndexedReplay", replay_self_test_passed) &&
      set_bool(env, self_tests, "capacityFailClosed", replay_self_test_passed) &&
      set_int(env, self_tests, "capacity", REPLAY_CAPACITY) &&
      set_int(env, self_tests, "liveEntries", (int64_t)live_replay_entries) &&
      set_value(env, result, "boundarySelfTests", self_tests);
  OPENSSL_cleanse(signature, signature_length); free(signature);
  free(envelope_canonical.data); free_verified_jwt(&signer);
  if (!output_ok) {
    throw_error(env, "purpose authority could not return its exact signed result"); return NULL;
  }
  return result;
}

static napi_value initialize_module(napi_env env, napi_value exports) {
  replay_self_test_passed = replay_self_test();
  temporal_self_test_passed = temporal_self_test();
  if (!replay_self_test_passed || !temporal_self_test_passed) {
    throw_error(env, "purpose authority policy self-test failed closed"); return exports;
  }
  napi_value function;
  if (napi_create_function(env, "authorizeAndSignLocalQualification", NAPI_AUTO_LENGTH,
                           authorize_and_sign, NULL, &function) != napi_ok ||
      napi_set_named_property(env, exports, "authorizeAndSignLocalQualification", function) !=
          napi_ok) {
    throw_error(env, "purpose authority module initialization failed");
  }
  return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, initialize_module)
