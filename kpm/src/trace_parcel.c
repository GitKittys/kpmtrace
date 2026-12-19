/*
 * trace_parcel.c — 从 binder parcel 里解出 Parcel.writeInterfaceToken 写的接口描述符
 *
 * 已在真机验证过能解出常见 AIDL 接口名。AIDL 生成的 stub 在 parcel 靠前位置写
 * "一个 int32 长度前缀 + 后面跟着该长度的 UTF-16LE 字符串"，逐 4 字节对齐扫描前 64
 * 字节，尝试按这个格式解析，校验解出来的字符串是可打印 ASCII 就当作命中。
 * 纯只读、不依赖任何外部状态、不改 parcel 内容。
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "trace.h"

int trace_extract_interface_token(const uint8_t *kbuf, uint32_t len, char *out, uint32_t outsz) {
  uint32_t off;

  if (!kbuf || !out || outsz < 2)
    return 0;
  out[0] = '\0';

  for (off = 0; off + 4 <= len && off < 64; off += 4) {
    int32_t slen;
    uint32_t bytes;
    const uint8_t *s;
    bool ok;
    uint32_t j;

    slen = *(const int32_t *)(kbuf + off);
    if (slen <= 0 || slen > 200)
      continue;
    bytes = (uint32_t)slen * 2u;
    if (off + 4 + bytes > len)
      continue;

    s = kbuf + off + 4;
    ok = true;
    for (j = 0; j < (uint32_t)slen; j++) {
      uint8_t lo = s[j * 2];
      uint8_t hi = s[j * 2 + 1];
      if (hi != 0 || lo < 0x20 || lo > 0x7e) {
        ok = false;
        break;
      }
    }
    if (!ok)
      continue;

    {
      uint32_t n = (uint32_t)slen;
      uint32_t k;
      if (n >= outsz)
        n = outsz - 1;
      for (k = 0; k < n; k++)
        out[k] = (char)s[k * 2];
      out[n] = '\0';
    }
    return 1;
  }
  return 0;
}
