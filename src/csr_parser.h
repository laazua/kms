/*
 * src/csr_parser.h — C3-01 PKCS#10 CSR 解析公共接口
 *
 * 复用 OpenSSL 3.5.8 的 X509_REQ / PEM_read_bio_X509_REQ / d2i_X509_REQ 解析 PEM 与 DER CSR，
 * 提取 Subject（C/O/OU/CN）、SAN（DNS/IP/EMAIL/URI）、KeyUsage、BasicConstraints（CA/pathLen）。
 * 不自行实现 ASN.1 / X.509 解析；签名材料只用于 CSR 自签名校验，不用于签发（签发归 S3.2）。
 * 输出为调用方分配的结构化视图（字段数量 + 逐项值/长度），接口不接收也不产生私钥材料。
 */
#ifndef KMS_CSR_PARSER_H_
#define KMS_CSR_PARSER_H_

#include <stddef.h>

/* 解析返回码：0 成功，负数可控错误 */
#define KMS_CSR_OK 0
#define KMS_CSR_ERR_INVALID (-1)
#define KMS_CSR_ERR_PARSE (-2)
#define KMS_CSR_ERR_NOMEM (-3)
#define KMS_CSR_ERR_RANGE (-4)
#define KMS_CSR_ERR_VERIFY (-5)
#define KMS_CSR_ERR_IO (-6)

/** 输入格式：PEM 文本或 DER 二进制 */
#define KMS_CSR_FORMAT_PEM 1
#define KMS_CSR_FORMAT_DER 2

/** 输入上限：超过即 KMS_CSR_ERR_RANGE，不分配、不解析 */
#define KMS_CSR_MAX_INPUT 1048576u
#define KMS_CSR_MAX_FIELDS 48u
#define KMS_CSR_MAX_VALUE 256u

/* KeyUsage 位掩码（与 OpenSSL KU_* 位序一致，头文件不依赖 OpenSSL） */
#define KMS_KU_DIGITAL_SIGNATURE 0x0001u
#define KMS_KU_NON_REPUDIATION 0x0002u
#define KMS_KU_KEY_ENCIPHERMENT 0x0004u
#define KMS_KU_DATA_ENCIPHERMENT 0x0008u
#define KMS_KU_KEY_AGREEMENT 0x0010u
#define KMS_KU_KEY_CERT_SIGN 0x0020u
#define KMS_KU_CRL_SIGN 0x0040u
#define KMS_KU_ENCIPHER_ONLY 0x0080u
#define KMS_KU_DECIPHER_ONLY 0x0100u

/** 视图内字段类型，逐项值保存在 value[0..len)（IP 为原始字节，其余为可打印 ASCII） */
typedef enum
{
    KMS_CSR_FIELD_SUBJECT_C = 0,
    KMS_CSR_FIELD_SUBJECT_O,
    KMS_CSR_FIELD_SUBJECT_OU,
    KMS_CSR_FIELD_SUBJECT_CN,
    KMS_CSR_FIELD_SAN_DNS,
    KMS_CSR_FIELD_SAN_IP,
    KMS_CSR_FIELD_SAN_EMAIL,
    KMS_CSR_FIELD_SAN_URI,
    KMS_CSR_FIELD_KEY_USAGE,
    KMS_CSR_FIELD_BASIC_CA,
    KMS_CSR_FIELD_BASIC_PATHLEN
} KmsCsrFieldType;

typedef struct
{
    KmsCsrFieldType type;
    unsigned char value[KMS_CSR_MAX_VALUE];
    size_t len;
} KmsCsrField;

typedef struct
{
    KmsCsrField fields[KMS_CSR_MAX_FIELDS];
    size_t field_count;
    unsigned int key_usage; /* KMS_KU_* 位掩码 */
    int has_key_usage;
    int basic_ca;        /* -1 未声明，0 FALSE，1 TRUE */
    int basic_pathlen;   /* -1 未声明 */
    int signature_valid; /* 1 CSR 自签名校验通过 */
} KmsCsrView;

/**
 * 解析内存中的 CSR。buf 非空且 0 < len <= KMS_CSR_MAX_INPUT，format 为 PEM/DER；
 * out 由调用方分配。失败时填充可读 err（可为空缓冲但 cap 需 > 0）。
 * @return KMS_CSR_OK 或负错误码；所有 OpenSSL 对象在成功/错误路径均释放。
 */
int kms_csr_parse(const unsigned char* buf, size_t len, int format, KmsCsrView* out, char* err, size_t err_cap);

/**
 * 读取并解析 CSR 文件：读入 mem_guard 锁定的临时缓冲，解析后用后零化/释放，
 * 再 volatile 逐字节校验为零；文件大小超过 KMS_CSR_MAX_INPUT 直接拒绝。
 * @return KMS_CSR_OK / KMS_CSR_ERR_IO / KMS_CSR_ERR_RANGE / 解析错误码
 */
int kms_csr_parse_file(const char* path, KmsCsrView* out, char* err, size_t err_cap);

/** 仅测试用：返回最近一次 kms_csr_parse_file 内部缓冲是否已逐字节零化（1 是 / 0 否 / -1 未调用）。 */
int kms_csr_file_buffer_zeroized(void);

#endif /* KMS_CSR_PARSER_H_ */
