/*
 * tests/stub/pkcs11.h — 仅测试用、非生产适配
 *
 * 本文件只提供 PKCS#11（Cryptoki）最小类型与函数声明，供 KMS_TEST_STUB=1 下的
 * 单元测试 / 集成测试使用，绝不可用于生产构建。生产适配层只包含厂商 PKCS#11
 * 头文件（由 Makefile 的 PKCS11_INC 指定），详见 docs/design/pkcs11-adapter.md。
 *
 * 可控返回值注入、敏感属性拒绝注入与调用序列记录接口为本 stub 私有，
 * 不属于 PKCS#11 标准 API。
 */
#ifndef KMS_TEST_STUB_PKCS11_H_
#define KMS_TEST_STUB_PKCS11_H_

#include <openssl/evp.h>

#include <stddef.h>

typedef unsigned long CK_RV;
typedef unsigned long CK_SLOT_ID;
typedef unsigned long CK_SESSION_HANDLE;
typedef unsigned long CK_OBJECT_HANDLE;
typedef unsigned long CK_OBJECT_CLASS;
typedef unsigned long CK_KEY_TYPE;
typedef unsigned long CK_ATTRIBUTE_TYPE;
typedef unsigned long CK_MECHANISM_TYPE;
typedef unsigned long CK_USER_TYPE;
typedef unsigned long CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef unsigned char CK_BBOOL;
typedef unsigned long CK_ULONG;
typedef void* CK_VOID_PTR;
typedef CK_BYTE* CK_BYTE_PTR;

#define CKR_OK ((CK_RV)0UL)
#define CKR_GENERAL_ERROR ((CK_RV)1UL)
#define CKR_CRYPTOKI_ALREADY_INITIALIZED ((CK_RV)2UL)
#define CKR_USER_ALREADY_LOGGED_IN ((CK_RV)3UL)
#define CKR_PIN_INCORRECT ((CK_RV)4UL)
#define CKR_SESSION_COUNT ((CK_RV)5UL)
#define CKR_ATTRIBUTE_SENSITIVE ((CK_RV)6UL)
#define CKR_ATTRIBUTE_TYPE_INVALID ((CK_RV)7UL)
#define CKR_OBJECT_HANDLE_INVALID ((CK_RV)8UL)
#define CKR_BUFFER_TOO_SMALL ((CK_RV)9UL)
#define CKR_KEY_HANDLE_INVALID ((CK_RV)10UL)
#define CKR_TEMPLATE_INCOMPLETE ((CK_RV)11UL)
#define CKR_MECHANISM_INVALID ((CK_RV)0x70UL)
#define CKR_KEY_TYPE_INCONSISTENT ((CK_RV)0x63UL)

#define CK_INVALID_HANDLE ((CK_SESSION_HANDLE)0UL)
#define CK_INVALID_OBJECT_HANDLE ((CK_OBJECT_HANDLE)0UL)
#define CKF_SERIAL_SESSION ((CK_FLAGS)0x00000004UL)
#define CKF_RW_SESSION ((CK_FLAGS)0x00000002UL)
#define CKU_USER ((CK_USER_TYPE)1UL)
#define CKU_SO ((CK_USER_TYPE)0UL)
#define CK_TRUE ((CK_BBOOL)1U)
#define CK_FALSE ((CK_BBOOL)0U)

#define CKO_PUBLIC_KEY ((CK_OBJECT_CLASS)2UL)
#define CKO_PRIVATE_KEY ((CK_OBJECT_CLASS)3UL)
#define CKO_CERTIFICATE ((CK_OBJECT_CLASS)4UL)

#define CKK_RSA ((CK_KEY_TYPE)0UL)
#define CKK_EC ((CK_KEY_TYPE)3UL)

#define CKM_RSA_PKCS ((CK_MECHANISM_TYPE)1UL)
#define CKM_ECDSA ((CK_MECHANISM_TYPE)2UL)

#define CKA_CLASS ((CK_ATTRIBUTE_TYPE)0UL)
#define CKA_TOKEN ((CK_ATTRIBUTE_TYPE)1UL)
#define CKA_LABEL ((CK_ATTRIBUTE_TYPE)2UL)
#define CKA_KEY_TYPE ((CK_ATTRIBUTE_TYPE)3UL)
#define CKA_SENSITIVE ((CK_ATTRIBUTE_TYPE)4UL)
#define CKA_EXTRACTABLE ((CK_ATTRIBUTE_TYPE)5UL)
#define CKA_DISABLED ((CK_ATTRIBUTE_TYPE)6UL)
#define CKA_VALUE ((CK_ATTRIBUTE_TYPE)7UL)
#define CKA_PRIVATE_EXPONENT ((CK_ATTRIBUTE_TYPE)8UL)
#define CKA_MODULUS ((CK_ATTRIBUTE_TYPE)9UL)
#define CKA_EC_PARAMS ((CK_ATTRIBUTE_TYPE)10UL)
#define CKA_EC_POINT ((CK_ATTRIBUTE_TYPE)11UL)
#define CKA_CERTIFICATE_TYPE ((CK_ATTRIBUTE_TYPE)12UL)
#define CKA_STUB_LABEL_MAX 64u

typedef struct CK_C_INITIALIZE_ARGS
{
    CK_VOID_PTR pReserved;
} CK_C_INITIALIZE_ARGS;

typedef CK_C_INITIALIZE_ARGS* CK_C_INITIALIZE_ARGS_PTR;

typedef struct CK_ATTRIBUTE
{
    CK_ATTRIBUTE_TYPE type;
    CK_VOID_PTR pValue;
    CK_ULONG ulValueLen;
} CK_ATTRIBUTE;

typedef struct CK_MECHANISM
{
    CK_MECHANISM_TYPE mechanism;
    CK_VOID_PTR pParameter;
    CK_ULONG ulParameterLen;
} CK_MECHANISM;

typedef CK_ATTRIBUTE* CK_ATTRIBUTE_PTR;
typedef CK_MECHANISM* CK_MECHANISM_PTR;
typedef CK_OBJECT_HANDLE* CK_OBJECT_HANDLE_PTR;
typedef CK_ULONG* CK_ULONG_PTR;
typedef CK_SLOT_ID* CK_SLOT_ID_PTR;
typedef unsigned char CK_UTF8CHAR;

typedef struct CK_VERSION
{
    CK_BYTE major;
    CK_BYTE minor;
} CK_VERSION;

typedef struct CK_TOKEN_INFO
{
    CK_UTF8CHAR label[32];
    CK_UTF8CHAR manufacturerID[32];
    CK_UTF8CHAR model[16];
    CK_BYTE serialNumber[16];
    CK_FLAGS flags;
    CK_ULONG ulMaxSessionCount;
    CK_ULONG ulSessionCount;
    CK_ULONG ulMaxRwSessionCount;
    CK_ULONG ulRwSessionCount;
    CK_ULONG ulMaxPinLen;
    CK_ULONG ulMinPinLen;
    CK_ULONG ulTotalPublicMemory;
    CK_ULONG ulFreePublicMemory;
    CK_ULONG ulTotalPrivateMemory;
    CK_ULONG ulFreePrivateMemory;
    CK_VERSION hardwareVersion;
    CK_VERSION firmwareVersion;
    CK_UTF8CHAR utcTime[16];
} CK_TOKEN_INFO;

typedef CK_TOKEN_INFO* CK_TOKEN_INFO_PTR;

/* PKCS#11 API（stub 实现见 tests/stub/pkcs11.c） */
CK_RV C_Initialize(CK_VOID_PTR p_init_args);
CK_RV C_Finalize(CK_VOID_PTR p_reserved);
CK_RV C_OpenSession(CK_SLOT_ID slot_id, CK_FLAGS flags, CK_VOID_PTR p_application, void* notify,
                    CK_SESSION_HANDLE* out_session);
CK_RV C_CloseSession(CK_SESSION_HANDLE session);
CK_RV C_GetSlotList(CK_BBOOL tokenPresent, CK_SLOT_ID_PTR pSlotList, CK_ULONG_PTR pulCount);
CK_RV C_GetTokenInfo(CK_SLOT_ID slotID, CK_TOKEN_INFO_PTR pInfo);
CK_RV C_Login(CK_SESSION_HANDLE session, CK_USER_TYPE user_type, CK_BYTE_PTR pin, CK_ULONG pin_len);
CK_RV C_GenerateKeyPair(CK_SESSION_HANDLE session, CK_MECHANISM_PTR p_mechanism, CK_ATTRIBUTE_PTR p_public_template,
                        CK_ULONG public_count, CK_ATTRIBUTE_PTR p_private_template, CK_ULONG private_count,
                        CK_OBJECT_HANDLE_PTR p_public_key, CK_OBJECT_HANDLE_PTR p_private_key);
CK_RV C_GetAttributeValue(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object, CK_ATTRIBUTE_PTR p_template,
                          CK_ULONG count);
CK_RV C_SetAttributeValue(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object, CK_ATTRIBUTE_PTR p_template,
                          CK_ULONG count);
CK_RV C_DestroyObject(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object);
CK_RV C_SignInit(CK_SESSION_HANDLE session, CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey);
CK_RV C_Sign(CK_SESSION_HANDLE session, CK_BYTE_PTR p_data, CK_ULONG data_len, CK_BYTE_PTR p_signature,
             CK_ULONG_PTR p_signature_len);
CK_RV C_DecryptInit(CK_SESSION_HANDLE session, CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey);
CK_RV C_Decrypt(CK_SESSION_HANDLE session, CK_BYTE_PTR p_encrypted, CK_ULONG encrypted_len, CK_BYTE_PTR p_data,
                CK_ULONG_PTR p_data_len);
CK_RV C_FindObjectsInit(CK_SESSION_HANDLE session, CK_ATTRIBUTE_PTR p_template, CK_ULONG count);
CK_RV C_FindObjects(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE_PTR p_object, CK_ULONG max_count, CK_ULONG_PTR p_count);
CK_RV C_FindObjectsFinal(CK_SESSION_HANDLE session);

/* 测试注入与记录接口（非标准 API） */
void kms_stub_reset(void);
/* 仅测试用：在第 nth 次调用 fn_name 时返回 rv（nth 从 1 计，<=0 清除该函数的注入） */
void kms_stub_set_rv_at(const char* fn_name, int nth, CK_RV rv);
/* 仅测试用：查询对象 CKA_DISABLED（1=禁用，0=启用，-1=对象不存在） */
int kms_stub_object_disabled(CK_OBJECT_HANDLE handle);
/* 仅测试用：模拟 SignInit 把会话与私钥句柄绑定，C_Sign 据此拒绝已禁用/失效句柄 */
void kms_stub_bind_sign_key(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle);
/* 仅测试用：读回对象 CKA_SENSITIVE / CKA_EXTRACTABLE 属性（1/0，读取失败 -1） */
int kms_stub_get_attribute(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle, CK_ATTRIBUTE_TYPE type);
/* 仅测试用：返回 stub 内固定测试 RSA 公钥（仅公开材料，不返回任何私钥字节） */
EVP_PKEY* kms_stub_get_test_pubkey(void);
/* 仅测试用：启用 stub 内固定测试私钥的真实签名，使 C_Sign 输出可被对应公钥验签 */
void kms_stub_enable_real_sign(int enable);
/* 仅测试用：返回 C_Sign 因绑定密钥禁用/失效而拒绝的次数 */
size_t kms_stub_sign_reject_count(void);
/* 仅测试用：返回产生签名的 C_Sign 调用次数（长度探测不计入） */
size_t kms_stub_sign_input_count(void);
/* 仅测试用：逐次记录 C_Sign 的会话/待签数据长度/输出签名长度（格式 sess=<n>,in=<n>,out=<n>，不记原文与签名位串） */
size_t kms_stub_sign_input_log(char* out, size_t cap);
/* 仅测试用：导出 C_SetAttributeValue 的参数记录（格式 h=<句柄>,t=<属性>,v=<值>） */
size_t kms_stub_setattr_log(char* out, size_t cap);
void kms_stub_inject(CK_RV initialize_rv, CK_RV login_rv, CK_RV open_rv, CK_RV close_rv, CK_RV finalize_rv);
void kms_stub_set_open_delay_ms(long delay_ms);
int kms_stub_call_count(const char* fn_name);
size_t kms_stub_call_log(char* out, size_t cap);
size_t kms_stub_open_handle_count(void);
void kms_stub_set_rv(const char* fn_name, CK_RV rv);
void kms_stub_set_attr_rv(CK_ATTRIBUTE_TYPE type, CK_RV rv);
void kms_stub_set_sign_output(const unsigned char* bytes, size_t len);
void kms_stub_set_decrypt_output(const unsigned char* bytes, size_t len);
void kms_stub_set_public_bytes(const unsigned char* bytes, size_t len);
void kms_stub_inject_generate_key_type(CK_KEY_TYPE key_type);
void kms_stub_set_find_result(CK_OBJECT_HANDLE handle);
size_t kms_stub_object_handle_count(void);
size_t kms_stub_live_object_count(void);

#endif /* KMS_TEST_STUB_PKCS11_H_ */
