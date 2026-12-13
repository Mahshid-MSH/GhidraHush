#ifndef WIN_STUBS_H
#define WIN_STUBS_H

#define WINAPI_PARTITION_DESKTOP 1
#define WINAPI_FAMILY_PARTITION(x) 1
#define DECLSPEC_DEPRECATED
#define _In_
#define _In_opt_
#define _Out_
#define _Inout_

typedef unsigned long ULONG;
typedef ULONG *PULONG;
typedef long LONG;
typedef LONG *PLONG;
typedef unsigned short USHORT;
typedef USHORT *PUSHORT;
typedef unsigned long DWORD;
typedef DWORD *PDWORD;
typedef DWORD *LPDWORD;
typedef unsigned long ULONG_PTR;
typedef int BOOL;
typedef void *HANDLE;
typedef void *PVOID;
typedef void *LPVOID;
typedef const void *LPCVOID;
typedef char *LPSTR;
typedef const char *LPCSTR;
typedef unsigned short WCHAR;
typedef WCHAR *PWSTR;
typedef unsigned short *LPWSTR;
typedef const unsigned short *LPCWSTR;
typedef long HRESULT;
typedef unsigned char BYTE;
typedef BYTE *PBYTE;
typedef unsigned short WORD;
typedef WORD *PWORD;
typedef int INT;
typedef unsigned int UINT;
typedef void VOID;

#endif