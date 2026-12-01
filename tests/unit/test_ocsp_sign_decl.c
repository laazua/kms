/*
 * tests/unit/test_ocsp_sign_decl.c — C3-07 OCSP 响应签名接口声明编译期断言
 *
 * 不产生外部符号、不需链接实现：只取函数地址用于未求值上下文（sizeof / typeof），
 * 校验 kms_ocsp_sign_response 的声明存在且函数指针类型与冻结契约一致。
 * 本 sprint 不实现 OCSP 服务、不产生响应字节。
 */
#include "ocsp_sign.h"

#include <stddef.h>
#include <stdio.h>

typedef int (*KmsOcspSignFn)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, const unsigned char*, size_t, int, int,
                             unsigned char*, size_t, size_t*);

_Static_assert(__builtin_types_compatible_p(__typeof__(&kms_ocsp_sign_response), KmsOcspSignFn),
               "kms_ocsp_sign_response 函数指针类型必须与契约签名一致");
_Static_assert(sizeof(&kms_ocsp_sign_response) == sizeof(KmsOcspSignFn),
               "kms_ocsp_sign_response 声明必须存在（未求值上下文，无外部符号）");

int main(void)
{
    printf("PASS test_ocsp_sign_decl（编译期声明断言，无外部符号、无需链接实现）\n");
    return 0;
}
