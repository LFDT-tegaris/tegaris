#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/engine.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#define MAX_FIELD_BYTES (1024U * 1024U)
#define ENGINE_PATH "/opt/openpc-pkcs11/usr/lib/x86_64-linux-gnu/engines-3/pkcs11.so"
#define MODULE_PATH "/opt/openpc-pkcs11/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"

enum operation {
  OP_ROOT_CERTIFICATE = 1,
  OP_SIGNER_REQUEST = 2,
  OP_ISSUE_SIGNER_CERTIFICATE = 3,
  OP_TLS_IDENTITY = 5,
};

struct field {
  unsigned char *data;
  size_t length;
};

struct engine_key {
  ENGINE *engine;
  EVP_PKEY *key;
};

static void fail(const char *message) {
  unsigned long error = ERR_peek_last_error();
  if (error != 0) {
    char detail[256];
    ERR_error_string_n(error, detail, sizeof(detail));
    fprintf(stderr, "i04-pkcs11-provisioner: %s: %s\n", message, detail);
  } else {
    fprintf(stderr, "i04-pkcs11-provisioner: %s\n", message);
  }
  exit(1);
}

static void *allocate(size_t length) {
  void *value = calloc(length == 0 ? 1 : length, 1);
  if (value == NULL) fail("allocation failed");
  return value;
}

static void read_exact(void *output, size_t length) {
  unsigned char *cursor = output;
  while (length > 0) {
    ssize_t count = read(STDIN_FILENO, cursor, length);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) fail("framed signer input ended early");
    cursor += (size_t)count;
    length -= (size_t)count;
  }
}

static struct field read_field(size_t maximum) {
  unsigned char encoded[4];
  read_exact(encoded, sizeof(encoded));
  uint32_t length = ((uint32_t)encoded[0] << 24U) | ((uint32_t)encoded[1] << 16U) |
                    ((uint32_t)encoded[2] << 8U) | (uint32_t)encoded[3];
  if (length > maximum) fail("framed signer input exceeded its bound");
  struct field result = {.data = allocate((size_t)length + 1U), .length = length};
  read_exact(result.data, result.length);
  result.data[result.length] = 0;
  return result;
}

static void write_exact(const void *input, size_t length) {
  const unsigned char *cursor = input;
  while (length > 0) {
    ssize_t count = write(STDOUT_FILENO, cursor, length);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) fail("signer output write failed");
    cursor += (size_t)count;
    length -= (size_t)count;
  }
}

static void write_framed(const unsigned char *data, size_t length) {
  if (length > UINT32_MAX) fail("signer output exceeded framing bound");
  unsigned char encoded[4] = {
      (unsigned char)(length >> 24U),
      (unsigned char)(length >> 16U),
      (unsigned char)(length >> 8U),
      (unsigned char)length,
  };
  write_exact(encoded, sizeof(encoded));
  write_exact(data, length);
}

static struct field read_proc_file(const char *path) {
  FILE *file = fopen(path, "rb");
  if (file == NULL) fail("process metadata inspection failed");
  unsigned char *buffer = allocate(256U * 1024U);
  size_t length = fread(buffer, 1, 256U * 1024U, file);
  if (ferror(file) != 0 || fclose(file) != 0) fail("process metadata read failed");
  return (struct field){.data = buffer, .length = length};
}

static int contains_bytes(const struct field *value, const char *needle) {
  size_t needle_length = strlen(needle);
  if (needle_length == 0 || value->length < needle_length) return 0;
  for (size_t index = 0; index <= value->length - needle_length; index += 1) {
    if (memcmp(value->data + index, needle, needle_length) == 0) return 1;
  }
  return 0;
}

static void inspect_self(int argc) {
  if (argc != 1) fail("provisioner accepts no command-line arguments");
  struct field cmdline = read_proc_file("/proc/self/cmdline");
  struct field environ = read_proc_file("/proc/self/environ");
  struct field mountinfo = read_proc_file("/proc/self/mountinfo");
  const char *forbidden[] = {"pkcs11:", "pin-source", "/custody", ".pin", "SOFTHSM2_CONF"};
  for (size_t index = 0; index < sizeof(forbidden) / sizeof(forbidden[0]); index += 1) {
    if (contains_bytes(&cmdline, forbidden[index]) || contains_bytes(&environ, forbidden[index])) {
      fail("provisioner process metadata contained forbidden secret metadata");
    }
  }
  fprintf(stderr,
          "OPENPC_I04_PROVISIONER_INSPECTION "
          "{\"argvCount\":1,\"forbiddenCmdlineMetadata\":false,"
          "\"forbiddenEnvironmentMetadata\":false,\"custodyMountPresent\":%s,"
          "\"mountinfoInspected\":true}\n",
          contains_bytes(&mountinfo, "/custody") ? "true" : "false");
  if (!contains_bytes(&mountinfo, "/custody")) fail("provisioner custody mount was absent");
  free(cmdline.data);
  free(environ.data);
  free(mountinfo.data);
}

static struct engine_key load_key(const char *key_reference, const struct field *pin) {
  if (pin->length < 8 || pin->length > 128 || memchr(pin->data, 0, pin->length) != NULL) {
    fail("token PIN framing was invalid");
  }
  ENGINE_load_dynamic();
  ENGINE *engine = ENGINE_by_id("dynamic");
  if (engine == NULL || ENGINE_ctrl_cmd_string(engine, "SO_PATH", ENGINE_PATH, 0) != 1 ||
      ENGINE_ctrl_cmd_string(engine, "ID", "pkcs11", 0) != 1 ||
      ENGINE_ctrl_cmd_string(engine, "LIST_ADD", "1", 0) != 1 ||
      ENGINE_ctrl_cmd_string(engine, "LOAD", NULL, 0) != 1 ||
      ENGINE_ctrl_cmd_string(engine, "MODULE_PATH", MODULE_PATH, 0) != 1 ||
      ENGINE_ctrl_cmd_string(engine, "PIN", (const char *)pin->data, 0) != 1 ||
      ENGINE_init(engine) != 1) {
    fail("PKCS11 engine initialization failed");
  }
  EVP_PKEY *key = ENGINE_load_private_key(engine, key_reference, NULL, NULL);
  if (key == NULL) fail("PKCS11 private key lookup failed");
  return (struct engine_key){.engine = engine, .key = key};
}

static void free_engine_key(struct engine_key *value) {
  EVP_PKEY_free(value->key);
  ENGINE_finish(value->engine);
  ENGINE_free(value->engine);
  value->key = NULL;
  value->engine = NULL;
}

static void add_name(X509_NAME *name, const char *field, const char *value) {
  if (X509_NAME_add_entry_by_txt(name, field, MBSTRING_ASC,
                                 (const unsigned char *)value, -1, -1, 0) != 1) {
    fail("certificate subject construction failed");
  }
}

static void add_extension(X509 *certificate, X509 *issuer, int nid, const char *value) {
  X509V3_CTX context;
  X509V3_set_ctx(&context, issuer, certificate, NULL, NULL, 0);
  X509_EXTENSION *extension = X509V3_EXT_conf_nid(NULL, &context, nid, (char *)value);
  if (extension == NULL || X509_add_ext(certificate, extension, -1) != 1) {
    X509_EXTENSION_free(extension);
    fail("certificate extension construction failed");
  }
  X509_EXTENSION_free(extension);
}

static struct field bio_bytes(BIO *bio) {
  BUF_MEM *memory = NULL;
  BIO_get_mem_ptr(bio, &memory);
  if (memory == NULL) fail("OpenSSL memory output was unavailable");
  struct field output = {.data = allocate(memory->length), .length = memory->length};
  memcpy(output.data, memory->data, memory->length);
  return output;
}

static struct field root_certificate(const struct field *pin) {
  struct engine_key root = load_key(
      "pkcs11:token=OPENPC-I04-LOCAL-ROOT;object=OPENPC-I04-TRUST-ROOT;type=private", pin);
  X509 *certificate = X509_new();
  if (certificate == NULL || X509_set_version(certificate, 2) != 1 ||
      ASN1_INTEGER_set(X509_get_serialNumber(certificate), 1) != 1 ||
      X509_gmtime_adj(X509_getm_notBefore(certificate), 0) == NULL ||
      X509_gmtime_adj(X509_getm_notAfter(certificate), 2L * 24L * 60L * 60L) == NULL ||
      X509_set_pubkey(certificate, root.key) != 1) {
    fail("root certificate construction failed");
  }
  X509_NAME *name = X509_get_subject_name(certificate);
  add_name(name, "CN", "OpenPC I04 Local Emulated Trust Root");
  add_name(name, "O", "OpenPC Local Development");
  add_name(name, "OU", "I04");
  if (X509_set_issuer_name(certificate, name) != 1) fail("root issuer construction failed");
  add_extension(certificate, certificate, NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
  add_extension(certificate, certificate, NID_key_usage, "critical,keyCertSign,cRLSign");
  add_extension(certificate, certificate, NID_subject_key_identifier, "hash");
  if (X509_sign(certificate, root.key, EVP_sha256()) <= 0) fail("root certificate signing failed");
  BIO *output = BIO_new(BIO_s_mem());
  if (output == NULL || PEM_write_bio_X509(output, certificate) != 1) {
    fail("root certificate encoding failed");
  }
  struct field result = bio_bytes(output);
  BIO_free(output);
  X509_free(certificate);
  free_engine_key(&root);
  return result;
}

static STACK_OF(X509_EXTENSION) *signer_extensions(void) {
  STACK_OF(X509_EXTENSION) *extensions = sk_X509_EXTENSION_new_null();
  if (extensions == NULL) fail("signer extension stack allocation failed");
  const struct {
    int nid;
    const char *value;
  } values[] = {
      {NID_basic_constraints, "critical,CA:FALSE"},
      {NID_key_usage, "critical,digitalSignature"},
      {NID_ext_key_usage, "codeSigning"},
      {NID_subject_alt_name, "URI:spiffe://openpc.local/i04/qualification-signer"},
  };
  for (size_t index = 0; index < sizeof(values) / sizeof(values[0]); index += 1) {
    X509_EXTENSION *extension =
        X509V3_EXT_conf_nid(NULL, NULL, values[index].nid, (char *)values[index].value);
    if (extension == NULL || sk_X509_EXTENSION_push(extensions, extension) == 0) {
      X509_EXTENSION_free(extension);
      sk_X509_EXTENSION_pop_free(extensions, X509_EXTENSION_free);
      fail("signer extension construction failed");
    }
  }
  return extensions;
}

static struct field signer_request(const struct field *pin) {
  struct engine_key signer = load_key(
      "pkcs11:token=OPENPC-I04-LOCAL-SIGNER;object=OPENPC-I04-ASSERTION-SIGNER;type=private",
      pin);
  X509_REQ *request = X509_REQ_new();
  if (request == NULL || X509_REQ_set_version(request, 0) != 1 ||
      X509_REQ_set_pubkey(request, signer.key) != 1) {
    fail("signer request construction failed");
  }
  X509_NAME *name = X509_REQ_get_subject_name(request);
  add_name(name, "CN", "OpenPC I04 Local PKCS11 Assertion Signer");
  add_name(name, "O", "OpenPC Local Development");
  add_name(name, "OU", "Qualification Signer");
  STACK_OF(X509_EXTENSION) *extensions = signer_extensions();
  if (X509_REQ_add_extensions(request, extensions) != 1 ||
      X509_REQ_sign(request, signer.key, EVP_sha256()) <= 0) {
    fail("signer request signing failed");
  }
  sk_X509_EXTENSION_pop_free(extensions, X509_EXTENSION_free);
  BIO *output = BIO_new(BIO_s_mem());
  if (output == NULL || PEM_write_bio_X509_REQ(output, request) != 1) {
    fail("signer request encoding failed");
  }
  struct field result = bio_bytes(output);
  BIO_free(output);
  X509_REQ_free(request);
  free_engine_key(&signer);
  return result;
}

static X509 *read_certificate(const struct field *value) {
  BIO *input = BIO_new_mem_buf(value->data, (int)value->length);
  X509 *certificate = input == NULL ? NULL : PEM_read_bio_X509(input, NULL, NULL, NULL);
  BIO_free(input);
  if (certificate == NULL) fail("certificate input was invalid");
  return certificate;
}

static X509_REQ *read_request(const struct field *value) {
  BIO *input = BIO_new_mem_buf(value->data, (int)value->length);
  X509_REQ *request = input == NULL ? NULL : PEM_read_bio_X509_REQ(input, NULL, NULL, NULL);
  BIO_free(input);
  if (request == NULL) fail("certificate request input was invalid");
  return request;
}

static struct field issue_signer_certificate(const struct field *pin,
                                             const struct field *root_pem,
                                             const struct field *request_pem) {
  struct engine_key root = load_key(
      "pkcs11:token=OPENPC-I04-LOCAL-ROOT;object=OPENPC-I04-TRUST-ROOT;type=private", pin);
  X509 *root_certificate_value = read_certificate(root_pem);
  X509_REQ *request = read_request(request_pem);
  EVP_PKEY *request_key = X509_REQ_get_pubkey(request);
  if (request_key == NULL || X509_REQ_verify(request, request_key) != 1) {
    fail("signer request verification failed");
  }
  X509 *certificate = X509_new();
  if (certificate == NULL || X509_set_version(certificate, 2) != 1 ||
      ASN1_INTEGER_set(X509_get_serialNumber(certificate), 2) != 1 ||
      X509_gmtime_adj(X509_getm_notBefore(certificate), 0) == NULL ||
      X509_gmtime_adj(X509_getm_notAfter(certificate), 24L * 60L * 60L) == NULL ||
      X509_set_subject_name(certificate, X509_REQ_get_subject_name(request)) != 1 ||
      X509_set_issuer_name(certificate, X509_get_subject_name(root_certificate_value)) != 1 ||
      X509_set_pubkey(certificate, request_key) != 1) {
    fail("signer certificate construction failed");
  }
  STACK_OF(X509_EXTENSION) *extensions = X509_REQ_get_extensions(request);
  for (int index = 0; extensions != NULL && index < sk_X509_EXTENSION_num(extensions); index += 1) {
    if (X509_add_ext(certificate, sk_X509_EXTENSION_value(extensions, index), -1) != 1) {
      fail("signer request extension transfer failed");
    }
  }
  sk_X509_EXTENSION_pop_free(extensions, X509_EXTENSION_free);
  add_extension(certificate, root_certificate_value, NID_subject_key_identifier, "hash");
  add_extension(certificate, root_certificate_value, NID_authority_key_identifier,
                "keyid,issuer");
  if (X509_sign(certificate, root.key, EVP_sha256()) <= 0) {
    fail("signer certificate issuance failed");
  }
  BIO *output = BIO_new(BIO_s_mem());
  if (output == NULL || PEM_write_bio_X509(output, certificate) != 1) {
    fail("signer certificate encoding failed");
  }
  struct field result = bio_bytes(output);
  BIO_free(output);
  X509_free(certificate);
  EVP_PKEY_free(request_key);
  X509_REQ_free(request);
  X509_free(root_certificate_value);
  free_engine_key(&root);
  return result;
}

static void tls_identity(void) {
  EVP_PKEY_CTX *key_context = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
  EVP_PKEY *key = NULL;
  if (key_context == NULL || EVP_PKEY_keygen_init(key_context) != 1 ||
      EVP_PKEY_CTX_set_rsa_keygen_bits(key_context, 2048) != 1 ||
      EVP_PKEY_keygen(key_context, &key) != 1) {
    fail("ephemeral TLS key generation failed");
  }
  X509 *certificate = X509_new();
  if (certificate == NULL || X509_set_version(certificate, 2) != 1 ||
      ASN1_INTEGER_set(X509_get_serialNumber(certificate), 3) != 1 ||
      X509_gmtime_adj(X509_getm_notBefore(certificate), 0) == NULL ||
      X509_gmtime_adj(X509_getm_notAfter(certificate), 24L * 60L * 60L) == NULL ||
      X509_set_pubkey(certificate, key) != 1) {
    fail("TLS certificate construction failed");
  }
  X509_NAME *name = X509_get_subject_name(certificate);
  add_name(name, "CN", "openpc-i04-signer");
  if (X509_set_issuer_name(certificate, name) != 1) fail("TLS issuer construction failed");
  add_extension(certificate, certificate, NID_subject_alt_name,
                "DNS:openpc-i04-qualification-signer.openpc-i04-local-qualification.svc");
  if (X509_sign(certificate, key, EVP_sha256()) <= 0) fail("TLS certificate signing failed");
  BIO *key_output = BIO_new(BIO_s_mem());
  BIO *certificate_output = BIO_new(BIO_s_mem());
  if (key_output == NULL || certificate_output == NULL ||
      PEM_write_bio_PrivateKey(key_output, key, NULL, NULL, 0, NULL, NULL) != 1 ||
      PEM_write_bio_X509(certificate_output, certificate) != 1) {
    fail("TLS identity encoding failed");
  }
  struct field key_pem = bio_bytes(key_output);
  struct field certificate_pem = bio_bytes(certificate_output);
  write_framed(key_pem.data, key_pem.length);
  write_framed(certificate_pem.data, certificate_pem.length);
  OPENSSL_cleanse(key_pem.data, key_pem.length);
  free(key_pem.data);
  free(certificate_pem.data);
  BIO_free(key_output);
  BIO_free(certificate_output);
  X509_free(certificate);
  EVP_PKEY_free(key);
  EVP_PKEY_CTX_free(key_context);
}

int main(int argc, char **argv) {
  (void)argv;
  inspect_self(argc);
  ERR_load_crypto_strings();
  struct field operation_field = read_field(4);
  if (operation_field.length != 4) fail("operation framing was invalid");
  uint32_t operation = ((uint32_t)operation_field.data[0] << 24U) |
                       ((uint32_t)operation_field.data[1] << 16U) |
                       ((uint32_t)operation_field.data[2] << 8U) |
                       (uint32_t)operation_field.data[3];
  free(operation_field.data);
  if (operation == OP_TLS_IDENTITY) {
    tls_identity();
    return 0;
  }
  struct field pin = read_field(128);
  struct field first = {.data = NULL, .length = 0};
  struct field second = {.data = NULL, .length = 0};
  struct field output;
  if (operation == OP_ROOT_CERTIFICATE) {
    output = root_certificate(&pin);
  } else if (operation == OP_SIGNER_REQUEST) {
    output = signer_request(&pin);
  } else if (operation == OP_ISSUE_SIGNER_CERTIFICATE) {
    first = read_field(MAX_FIELD_BYTES);
    second = read_field(MAX_FIELD_BYTES);
    output = issue_signer_certificate(&pin, &first, &second);
  } else {
    fail("unknown provisioning-only operation");
  }
  write_exact(output.data, output.length);
  OPENSSL_cleanse(pin.data, pin.length);
  free(pin.data);
  free(first.data);
  free(second.data);
  free(output.data);
  return 0;
}
