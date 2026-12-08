/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Clean-room x86_64 NT 10.0 ABI definitions for Glassbone.
 *
 * Every function pointer crossing between Linux SysV AMD64 kernel code and
 * loaded PE64 Windows drivers MUST carry NTAPI (__attribute__((ms_abi))).
 */
#ifndef _GLASSBONE_NT_ABI_H
#define _GLASSBONE_NT_ABI_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdint.h>
#include <stddef.h>
#endif

#if defined(__x86_64__) && !defined(_WIN64)
#define NTAPI __attribute__((ms_abi))
#else
#define NTAPI
#endif

typedef int32_t   NTSTATUS;
typedef uint8_t   BOOLEAN;
typedef uint8_t   KIRQL;
typedef uint8_t   CCHAR;
typedef uint16_t  USHORT;
typedef uint16_t  WCHAR;
typedef uint32_t  ULONG;
typedef int32_t   LONG;
typedef uint64_t  ULONG64;
typedef uint64_t  ULONG_PTR;
typedef int64_t   LONG_PTR;
typedef uint64_t  SIZE_T;
typedef uint64_t  POOL_FLAGS;
typedef uint64_t  KSPIN_LOCK;
typedef void     *PVOID;
typedef void     *HANDLE;

/* Common NTSTATUS codes */
#define STATUS_SUCCESS                  ((NTSTATUS)0x00000000L)
#define STATUS_UNSUCCESSFUL             ((NTSTATUS)0xC0000001L)
#define STATUS_NOT_IMPLEMENTED          ((NTSTATUS)0xC0000002L)
#define STATUS_INVALID_INFO_CLASS       ((NTSTATUS)0xC0000003L)
#define STATUS_INVALID_PARAMETER        ((NTSTATUS)0xC000000DL)
#define STATUS_NO_SUCH_DEVICE           ((NTSTATUS)0xC000000EL)
#define STATUS_INVALID_DEVICE_REQUEST   ((NTSTATUS)0xC0000010L)
#define STATUS_INSUFFICIENT_RESOURCES   ((NTSTATUS)0xC000009AL)
#define STATUS_BUFFER_TOO_SMALL         ((NTSTATUS)0xC0000023L)
#define STATUS_OBJECT_NAME_COLLISION    ((NTSTATUS)0xC0000035L)

#define NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)

/* IRP major function codes */
#define IRP_MJ_CREATE                   0x00
#define IRP_MJ_CLOSE                    0x02
#define IRP_MJ_READ                     0x03
#define IRP_MJ_WRITE                    0x04
#define IRP_MJ_DEVICE_CONTROL           0x0E
#define IRP_MJ_INTERNAL_DEVICE_CONTROL  0x0F
#define IRP_MJ_CLEANUP                  0x12
#define IRP_MJ_PNP                      0x1B
#define IRP_MJ_MAXIMUM_FUNCTION         0x1B

/* Device flags */
#define DO_BUFFERED_IO                  0x00000004U
#define DO_DIRECT_IO                    0x00000010U
#define DO_DEVICE_INITIALIZING          0x00000080U

/* Pool flags (NT 10.0 ExAllocatePool2) */
#define POOL_FLAG_NON_PAGED             0x0000000000000040ULL
#define POOL_FLAG_PAGED                 0x0000000000000100ULL
#define POOL_FLAG_UNINITIALIZED         0x0000000000000002ULL

/* Legacy POOL_TYPE values (ExAllocatePoolWithTag) */
#define NonPagedPool                    0
#define PagedPool                       1
#define NonPagedPoolNx                  512

/* IO priority boost */
#define IO_NO_INCREMENT                 0

/* Forward declarations */
struct _DRIVER_OBJECT;
struct _DEVICE_OBJECT;
struct _IRP;
struct _IO_STACK_LOCATION;

typedef struct _LIST_ENTRY {
	struct _LIST_ENTRY *Flink;
	struct _LIST_ENTRY *Blink;
} LIST_ENTRY, *PLIST_ENTRY;

typedef struct _UNICODE_STRING {
	USHORT Length;
	USHORT MaximumLength;
	WCHAR *Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

typedef struct _IO_STATUS_BLOCK {
	union {
		NTSTATUS Status;
		PVOID    Pointer;
	};
	ULONG_PTR Information;
} IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;

typedef struct _DISPATCHER_HEADER {
	uint8_t  Type;
	uint8_t  Reserved1;
	uint8_t  Size;
	uint8_t  Reserved2;
	LONG     SignalState;
	LIST_ENTRY WaitListHead;
} DISPATCHER_HEADER;

typedef struct _KEVENT {
	DISPATCHER_HEADER Header;
} KEVENT, *PKEVENT;

/*
 * Clean-room x86_64 IO_STACK_LOCATION (72 bytes on x64 NT 10.0).
 * Parameters.DeviceIoControl matches standard x64 offsets.
 */
typedef struct _IO_STACK_LOCATION {
	uint8_t  MajorFunction;
	uint8_t  MinorFunction;
	uint8_t  Flags;
	uint8_t  Control;
	uint32_t _pad0;
	union {
		struct {
			ULONG  OutputBufferLength;
			ULONG  _pad_out;
			ULONG  InputBufferLength;
			ULONG  _pad_in;
			ULONG  IoControlCode;
			ULONG  _pad_code;
			PVOID  Type3InputBuffer;
		} DeviceIoControl;
		struct {
			ULONG  Length;
			ULONG  _pad_len;
			ULONG  Key;
			ULONG  _pad_key;
			int64_t ByteOffset;
		} ReadWrite;
		struct {
			PVOID Arg1;
			PVOID Arg2;
			PVOID Arg3;
			PVOID Arg4;
		} Others;
	} Parameters;
	struct _DEVICE_OBJECT *DeviceObject;
	PVOID    FileObject;
	PVOID    CompletionRoutine;
	PVOID    Context;
} IO_STACK_LOCATION, *PIO_STACK_LOCATION;

/*
 * Clean-room x86_64 IRP matching key NT 10.0 offsets used by WDM drivers.
 * Tail.Overlay.CurrentStackLocation is provided via helper and standard offset.
 */
typedef struct _IRP {
	int16_t  Type;
	USHORT   Size;
	uint32_t _pad0;
	PVOID    MdlAddress;
	ULONG    Flags;
	uint32_t _pad1;
	union {
		struct _IRP *MasterIrp;
		LONG         IrpCount;
		PVOID        SystemBuffer;
	} AssociatedIrp;
	LIST_ENTRY      ThreadListEntry;
	IO_STATUS_BLOCK IoStatus;
	CCHAR           RequestorMode;
	BOOLEAN         PendingReturned;
	CCHAR           StackCount;
	CCHAR           CurrentLocation;
	BOOLEAN         Cancel;
	KIRQL           CancelIrql;
	CCHAR           ApcEnvironment;
	uint8_t         AllocationFlags;
	PIO_STATUS_BLOCK UserIosb;
	PKEVENT         UserEvent;
	uint64_t        Overlay[2];
	PVOID           CancelRoutine;
	PVOID           UserBuffer;
	struct {
		PVOID              DriverContext[4];
		PVOID              Thread;
		char              *AuxiliaryBuffer;
		LIST_ENTRY         ListEntry;
		PIO_STACK_LOCATION CurrentStackLocation;
		PVOID              OriginalFileObject;
	} Tail;
} IRP, *PIRP;

typedef NTSTATUS (NTAPI *PDRIVER_INITIALIZE)(
	struct _DRIVER_OBJECT *DriverObject,
	PUNICODE_STRING RegistryPath
);

typedef void (NTAPI *PDRIVER_UNLOAD)(
	struct _DRIVER_OBJECT *DriverObject
);

typedef NTSTATUS (NTAPI *PDRIVER_DISPATCH)(
	struct _DEVICE_OBJECT *DeviceObject,
	PIRP Irp
);

/*
 * Clean-room x86_64 DEVICE_OBJECT matching standard NT 10.0 field layout
 * for WDM drivers accessing DriverObject, NextDevice, Flags, DeviceExtension.
 */
typedef struct _DEVICE_OBJECT {
	int16_t  Type;
	USHORT   Size;
	LONG     ReferenceCount;
	struct _DRIVER_OBJECT *DriverObject;
	struct _DEVICE_OBJECT *NextDevice;
	struct _DEVICE_OBJECT *AttachedDevice;
	PIRP     CurrentIrp;
	PVOID    Timer;
	ULONG    Flags;
	ULONG    Characteristics;
	PVOID    Vpb;
	PVOID    DeviceExtension;
	ULONG    DeviceType;
	CCHAR    StackSize;
	uint8_t  _pad[3];
	/* Glassbone private tail (invisible to drivers) */
	void    *gb_private;
} DEVICE_OBJECT, *PDEVICE_OBJECT;

/*
 * Clean-room x86_64 DRIVER_OBJECT matching standard NT 10.0 field offsets:
 *   +0x00 Type/Size, +0x08 DeviceObject, +0x10 Flags, +0x18 DriverStart,
 *   +0x20 DriverSize, +0x28 DriverSection, +0x30 DriverExtension,
 *   +0x38 DriverName, +0x48 HardwareDatabase, +0x50 FastIoDispatch,
 *   +0x58 DriverInit, +0x60 DriverStartIo, +0x68 DriverUnload,
 *   +0x70 MajorFunction[28]
 */
typedef struct _DRIVER_OBJECT {
	int16_t          Type;
	USHORT           Size;
	uint32_t         _pad0;
	PDEVICE_OBJECT   DeviceObject;
	ULONG            Flags;
	uint32_t         _pad1;
	PVOID            DriverStart;
	ULONG            DriverSize;
	uint32_t         _pad2;
	PVOID            DriverSection;
	PVOID            DriverExtension;
	UNICODE_STRING   DriverName;
	PUNICODE_STRING  HardwareDatabase;
	PVOID            FastIoDispatch;
	PDRIVER_INITIALIZE DriverInit;
	PVOID            DriverStartIo;
	PDRIVER_UNLOAD   DriverUnload;
	PDRIVER_DISPATCH MajorFunction[IRP_MJ_MAXIMUM_FUNCTION + 1];
	/* Glassbone private tail (invisible to drivers) */
	void            *gb_private;
} DRIVER_OBJECT, *PDRIVER_OBJECT;

/* Sanity checks on critical x64 NT 10.0 ABI offsets */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(offsetof(DRIVER_OBJECT, DeviceObject) == 0x08, "DRIVER_OBJECT.DeviceObject offset");
_Static_assert(offsetof(DRIVER_OBJECT, DriverStart) == 0x18, "DRIVER_OBJECT.DriverStart offset");
_Static_assert(offsetof(DRIVER_OBJECT, DriverName) == 0x38, "DRIVER_OBJECT.DriverName offset");
_Static_assert(offsetof(DRIVER_OBJECT, DriverUnload) == 0x68, "DRIVER_OBJECT.DriverUnload offset");
_Static_assert(offsetof(DRIVER_OBJECT, MajorFunction) == 0x70, "DRIVER_OBJECT.MajorFunction offset");
_Static_assert(offsetof(DEVICE_OBJECT, DriverObject) == 0x08, "DEVICE_OBJECT.DriverObject offset");
_Static_assert(offsetof(DEVICE_OBJECT, Flags) == 0x30, "DEVICE_OBJECT.Flags offset");
_Static_assert(offsetof(DEVICE_OBJECT, DeviceExtension) == 0x40, "DEVICE_OBJECT.DeviceExtension offset");
_Static_assert(offsetof(IRP, AssociatedIrp) == 0x18, "IRP.AssociatedIrp offset");
_Static_assert(offsetof(IRP, IoStatus) == 0x30, "IRP.IoStatus offset");
_Static_assert(offsetof(IO_STACK_LOCATION, Parameters) == 0x08, "IO_STACK_LOCATION.Parameters offset");
_Static_assert(offsetof(IO_STACK_LOCATION, DeviceObject) == 0x28, "IO_STACK_LOCATION.DeviceObject offset");
#endif

static inline PIO_STACK_LOCATION gb_io_get_current_irp_stack_location(PIRP irp)
{
	return irp->Tail.CurrentStackLocation;
}

#endif /* _GLASSBONE_NT_ABI_H */
