/* examples/mtls_client.h — 最小 mTLS 客户端接口（仅连接→签名→验签；S4.2 扩展超时/重试/故障转移） */
#ifndef KMS_MTLS_CLIENT_H_
#define KMS_MTLS_CLIENT_H_

#include <stddef.h>

int kms_mtls_client_call(const char* host, int port, const char* ca_file, const char* cert_file, const char* key_file,
                         const char* req_wire, size_t req_len, char* out_resp, size_t cap, size_t* out_len, char* err,
                         size_t err_cap);

#endif /* KMS_MTLS_CLIENT_H_ */
