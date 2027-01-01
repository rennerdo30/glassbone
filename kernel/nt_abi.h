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
#include <linux/sizes.h> /* SZ_4K; which other headers bring it differs between kernel versions */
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
typedef int8_t    CCHAR;
typedef char      CHAR;
typedef uint8_t   UCHAR;
typedef int16_t   SHORT;
typedef uint16_t  USHORT;
typedef uint16_t  WCHAR;
typedef uint32_t  ULONG;
typedef int32_t   LONG;
typedef int64_t   LONGLONG;
typedef uint64_t  ULONGLONG;
typedef uint64_t  ULONG64;
typedef uint64_t  ULONG_PTR;
typedef int64_t   LONG_PTR;
typedef uint64_t  SIZE_T;
typedef SIZE_T   *PSIZE_T;
typedef uint64_t  POOL_FLAGS;
typedef uint64_t  KSPIN_LOCK;
typedef ULONG_PTR KAFFINITY;
typedef KAFFINITY *PKAFFINITY;
typedef CCHAR     KPROCESSOR_MODE;
typedef LONG      KPRIORITY;
typedef ULONG     ACCESS_MASK;
typedef ULONG    *PULONG;
typedef void     *PVOID;
typedef void     *HANDLE;
typedef HANDLE   *PHANDLE;
typedef PVOID     PEPROCESS;
typedef PVOID     PETHREAD;
typedef PVOID     POBJECT_TYPE;

typedef union _LARGE_INTEGER {
	struct {
		ULONG LowPart;
		LONG  HighPart;
	};
	LONGLONG QuadPart;
} LARGE_INTEGER, *PLARGE_INTEGER, PHYSICAL_ADDRESS, *PPHYSICAL_ADDRESS;

/* Common NTSTATUS codes */
#define STATUS_SUCCESS                  ((NTSTATUS)0x00000000L)
#define STATUS_WAIT_0                   ((NTSTATUS)0x00000000L)
#define STATUS_ABANDONED_WAIT_0         ((NTSTATUS)0x00000080L)
#define STATUS_USER_APC                 ((NTSTATUS)0x000000C0L)
#define STATUS_ALERTED                  ((NTSTATUS)0x00000101L)
#define STATUS_TIMEOUT                  ((NTSTATUS)0x00000102L)
#define STATUS_PENDING                  ((NTSTATUS)0x00000103L)
#define STATUS_DATATYPE_MISALIGNMENT    ((NTSTATUS)0x80000002L)
#define STATUS_BUFFER_OVERFLOW          ((NTSTATUS)0x80000005L)
#define STATUS_PARTIAL_COPY             ((NTSTATUS)0x8000000DL)
#define STATUS_NO_MORE_ENTRIES          ((NTSTATUS)0x8000001AL)
#define STATUS_UNSUCCESSFUL             ((NTSTATUS)0xC0000001L)
#define STATUS_NOT_IMPLEMENTED          ((NTSTATUS)0xC0000002L)
#define STATUS_GRAPHICS_DRIVER_MISMATCH ((NTSTATUS)0xC01E0009L)
#define STATUS_INVALID_IMAGE_FORMAT     ((NTSTATUS)0xC000007BU)
#define STATUS_INVALID_INFO_CLASS       ((NTSTATUS)0xC0000003L)
#define STATUS_INFO_LENGTH_MISMATCH     ((NTSTATUS)0xC0000004L)
#define STATUS_ACCESS_VIOLATION         ((NTSTATUS)0xC0000005L)
#define STATUS_INVALID_HANDLE           ((NTSTATUS)0xC0000008L)
#define STATUS_INVALID_CID              ((NTSTATUS)0xC000000BL)
#define STATUS_INVALID_PARAMETER        ((NTSTATUS)0xC000000DL)
#define STATUS_NO_SUCH_DEVICE           ((NTSTATUS)0xC000000EL)
#define STATUS_INVALID_DEVICE_REQUEST   ((NTSTATUS)0xC0000010L)
#define STATUS_END_OF_FILE              ((NTSTATUS)0xC0000011L)
#define STATUS_MORE_PROCESSING_REQUIRED ((NTSTATUS)0xC0000016L)
#define STATUS_NO_MEMORY                ((NTSTATUS)0xC0000017L)
#define STATUS_INVALID_VIEW_SIZE        ((NTSTATUS)0xC000001FL)
#define STATUS_ACCESS_DENIED            ((NTSTATUS)0xC0000022L)
#define STATUS_INVALID_PARAMETER_2      ((NTSTATUS)0xC00000F0L)
#define STATUS_INVALID_PARAMETER_3      ((NTSTATUS)0xC00000F1L)
#define STATUS_INVALID_PARAMETER_4      ((NTSTATUS)0xC00000F2L)
#define STATUS_INVALID_FILE_FOR_SECTION ((NTSTATUS)0xC0000020L)
#define STATUS_FILE_LOCK_CONFLICT       ((NTSTATUS)0xC0000054L)
#define STATUS_CANT_WAIT                ((NTSTATUS)0xC00000D8L)
#define STATUS_UNEXPECTED_IO_ERROR      ((NTSTATUS)0xC00000E9L)
#define STATUS_FILE_CLOSED              ((NTSTATUS)0xC0000128L)
#define STATUS_DEVICE_REMOVED           ((NTSTATUS)0xC00002B6L)
#define STATUS_INVALID_PARAMETER_5      ((NTSTATUS)0xC00000F3L)
#define STATUS_INVALID_BUFFER_SIZE      ((NTSTATUS)0xC0000206L)
#define STATUS_DEVICE_NOT_READY         ((NTSTATUS)0xC00000A3L)
#define STATUS_FILE_INVALID             ((NTSTATUS)0xC0000098L)
#define STATUS_BUFFER_TOO_SMALL         ((NTSTATUS)0xC0000023L)
#define STATUS_OBJECT_TYPE_MISMATCH     ((NTSTATUS)0xC0000024L)
#define STATUS_OBJECT_NAME_NOT_FOUND    ((NTSTATUS)0xC0000034L)
#define STATUS_OBJECT_NAME_COLLISION    ((NTSTATUS)0xC0000035L)
#define STATUS_OBJECT_PATH_NOT_FOUND    ((NTSTATUS)0xC000003AL)
#define STATUS_SHARING_VIOLATION        ((NTSTATUS)0xC0000043L)
#define STATUS_DELETE_PENDING           ((NTSTATUS)0xC0000056L)
#define STATUS_PLUGPLAY_QUERY_VETOED    ((NTSTATUS)0x80000028L)
#define STATUS_REVISION_MISMATCH        ((NTSTATUS)0xC0000059L)
#define STATUS_INVALID_ACL              ((NTSTATUS)0xC0000077L)
#define STATUS_INVALID_SID              ((NTSTATUS)0xC0000078L)
#define STATUS_INTEGER_OVERFLOW         ((NTSTATUS)0xC0000095L)
#define STATUS_ALLOTTED_SPACE_EXCEEDED  ((NTSTATUS)0xC0000099L)
#define STATUS_INSUFFICIENT_RESOURCES   ((NTSTATUS)0xC000009AL)
#define STATUS_BAD_DESCRIPTOR_FORMAT    ((NTSTATUS)0xC00000E7L)
#define STATUS_CANCELLED                ((NTSTATUS)0xC0000120L)
#define STATUS_THREAD_IS_TERMINATING    ((NTSTATUS)0xC000004BL)
#define STATUS_PROCESS_IS_TERMINATING   ((NTSTATUS)0xC000010AL)
#define STATUS_OBJECT_NAME_EXISTS       ((NTSTATUS)0x40000000L)
#define STATUS_OBJECT_NAME_INVALID      ((NTSTATUS)0xC0000033L)
#define STATUS_OBJECT_PATH_SYNTAX_BAD   ((NTSTATUS)0xC000003BL)
#define STATUS_HANDLE_NOT_CLOSABLE      ((NTSTATUS)0xC0000235L)
#define STATUS_NOT_SUPPORTED            ((NTSTATUS)0xC00000BBU)
#define STATUS_NOT_SAME_OBJECT          ((NTSTATUS)0xC00001ACU)
#define STATUS_ALREADY_REGISTERED       ((NTSTATUS)0xC0000718U)
#define STATUS_NAME_TOO_LONG            ((NTSTATUS)0xC0000106U)
#define STATUS_MORE_ENTRIES             ((NTSTATUS)0x00000105L)
#define STATUS_INTERNAL_ERROR           ((NTSTATUS)0xC00000E5L)
#define STATUS_CANNOT_DELETE            ((NTSTATUS)0xC0000121L)
#define STATUS_KEY_DELETED              ((NTSTATUS)0xC000017CL)
#define STATUS_CHILD_MUST_BE_VOLATILE   ((NTSTATUS)0xC0000181L)
#define STATUS_NOT_FOUND                ((NTSTATUS)0xC0000225L)
#define STATUS_INVALID_PARAMETER_MIX    ((NTSTATUS)0xC0000030L)
#define STATUS_NETWORK_UNREACHABLE      ((NTSTATUS)0xC000023CL)
#define STATUS_TRANSACTIONAL_CONFLICT   ((NTSTATUS)0xC0190001L)
#define STATUS_INVALID_TRANSACTION      ((NTSTATUS)0xC0190002L)
#define STATUS_TRANSACTION_NOT_ACTIVE   ((NTSTATUS)0xC0190003L)
#define STATUS_TRANSACTION_ALREADY_ABORTED ((NTSTATUS)0xC0190015L)
#define STATUS_TRANSACTION_ALREADY_COMMITTED ((NTSTATUS)0xC0190016L)
#define STATUS_TRANSACTION_NOT_FOUND    ((NTSTATUS)0xC019004EL)
#define STATUS_TRANSACTION_NO_SUPERIOR  ((NTSTATUS)0xC019005FL)

/* IRQL levels */
#define PASSIVE_LEVEL                   0
#define APC_LEVEL                       1
#define DISPATCH_LEVEL                  2
#define HIGH_LEVEL                      15

/* Processor modes */
#define KernelMode                      0
#define UserMode                        1

/* Wait types */
#define WaitAll                         0
#define WaitAny                         1

/* Dispatcher object header types */
#define NotificationEvent               0
#define SynchronizationEvent            1
#define MutantObject                    2
#define ProcessObject                   3
#define QueueObject                     4
#define SemaphoreObject                 5
#define ThreadObject                    6
#define TimerNotificationObject         8
#define TimerSynchronizationObject      9

/* MDL flags */
#define MDL_MAPPED_TO_SYSTEM_VA         0x0001
#define MDL_PAGES_LOCKED                0x0002
#define MDL_SOURCE_IS_NONPAGED_POOL     0x0004
#define MDL_ALLOCATED_FIXED_SIZE        0x0008
#define MDL_PARTIAL                     0x0010
#define MDL_PARTIAL_HAS_BEEN_MAPPED     0x0020
#define MDL_IO_PAGE_READ                0x0040
#define MDL_WRITE_OPERATION             0x0080
#define MDL_PAGE_CONTENTS_INVARIANT     0x4000

/* MmCopyMemory flags */
#define MM_COPY_MEMORY_PHYSICAL         0x00000001U
#define MM_COPY_MEMORY_VIRTUAL          0x00000002U

/* ObRegisterCallbacks filter version */
#define OB_FLT_REGISTRATION_VERSION     0x0100U
#define OB_OPERATION_HANDLE_CREATE      0x00000001U
#define OB_OPERATION_HANDLE_DUPLICATE   0x00000002U
#define OB_PREOP_SUCCESS                0

/* MemoryBasicInformation constants */
#define MEM_COMMIT                      0x00001000U
#define MEM_RESERVE                     0x00002000U
#define MEM_FREE                        0x00010000U
#define MEM_PRIVATE                     0x00020000U
#define MEM_MAPPED                      0x00040000U
#define MEM_IMAGE                       0x01000000U

#define NT_PAGE_NOACCESS                0x01U
#define NT_PAGE_READONLY                0x02U
#define NT_PAGE_READWRITE               0x04U
#define NT_PAGE_EXECUTE                 0x10U
#define NT_PAGE_EXECUTE_READ            0x20U
#define NT_PAGE_EXECUTE_READWRITE       0x40U

/* RTL_QUERY_REGISTRY flags */
#define RTL_QUERY_REGISTRY_SUBKEY       0x00000001U
#define RTL_QUERY_REGISTRY_TOPKEY       0x00000002U
#define RTL_QUERY_REGISTRY_REQUIRED     0x00000004U
#define RTL_QUERY_REGISTRY_NOVALUE      0x00000008U
#define RTL_QUERY_REGISTRY_NOEXPAND     0x00000010U
#define RTL_QUERY_REGISTRY_DIRECT       0x00000020U
#define RTL_QUERY_REGISTRY_DELETE       0x00000040U

#define NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)

/* IRP major function codes */
#define IRP_MJ_CREATE                   0x00
#define IRP_MJ_CLOSE                    0x02
#define IRP_MJ_READ                     0x03
#define IRP_MJ_WRITE                    0x04
#define IRP_MJ_QUERY_INFORMATION        0x05
#define IRP_MJ_SET_INFORMATION          0x06
#define IRP_MJ_QUERY_EA                 0x07
#define IRP_MJ_SET_EA                   0x08
#define IRP_MJ_FLUSH_BUFFERS            0x09
#define IRP_MJ_QUERY_VOLUME_INFORMATION 0x0A
#define IRP_MJ_SET_VOLUME_INFORMATION   0x0B
#define IRP_MJ_DIRECTORY_CONTROL        0x0C
#define IRP_MJ_FILE_SYSTEM_CONTROL      0x0D
#define IRP_MJ_DEVICE_CONTROL           0x0E
#define IRP_MJ_INTERNAL_DEVICE_CONTROL  0x0F
#define IRP_MJ_SHUTDOWN                 0x10
#define IRP_MJ_LOCK_CONTROL             0x11
#define IRP_MJ_CLEANUP                  0x12
#define IRP_MJ_QUERY_SECURITY           0x14
#define IRP_MJ_SET_SECURITY             0x15
#define IRP_MJ_POWER                    0x16
#define IRP_MJ_SYSTEM_CONTROL           0x17
#define IRP_MJ_PNP                      0x1B
#define IRP_MJ_MAXIMUM_FUNCTION         0x1B

/* IRP_MJ_PNP minor function codes */
#define IRP_MN_START_DEVICE                  0x00
#define IRP_MN_QUERY_REMOVE_DEVICE           0x01
#define IRP_MN_REMOVE_DEVICE                 0x02
#define IRP_MN_CANCEL_REMOVE_DEVICE          0x03
#define IRP_MN_STOP_DEVICE                   0x04
#define IRP_MN_QUERY_STOP_DEVICE             0x05
#define IRP_MN_CANCEL_STOP_DEVICE            0x06
#define IRP_MN_QUERY_DEVICE_RELATIONS        0x07
#define IRP_MN_QUERY_INTERFACE               0x08
#define IRP_MN_QUERY_CAPABILITIES            0x09
#define IRP_MN_QUERY_RESOURCES               0x0A
#define IRP_MN_QUERY_RESOURCE_REQUIREMENTS   0x0B
#define IRP_MN_QUERY_DEVICE_TEXT             0x0C
#define IRP_MN_FILTER_RESOURCE_REQUIREMENTS  0x0D
#define IRP_MN_EJECT                         0x11
#define IRP_MN_QUERY_ID                      0x13
#define IRP_MN_QUERY_PNP_DEVICE_STATE        0x14
#define IRP_MN_QUERY_BUS_INFORMATION         0x15
#define IRP_MN_SURPRISE_REMOVAL              0x17
#define IRP_MN_DEVICE_ENUMERATED             0x19

/* Minor functions of requests to file systems */
#define IRP_MN_QUERY_DIRECTORY               0x01
#define IRP_MN_NOTIFY_CHANGE_DIRECTORY       0x02
#define IRP_MN_NOTIFY_CHANGE_DIRECTORY_EX    0x03
#define IRP_MN_LOCK                          0x01
#define IRP_MN_UNLOCK_SINGLE                 0x02
#define IRP_MN_UNLOCK_ALL                    0x03
#define IRP_MN_UNLOCK_ALL_BY_KEY             0x04
#define IRP_MN_WAIT_WAKE                     0x00
#define IRP_MN_SET_POWER                     0x02
#define IRP_MN_QUERY_POWER                   0x03
#define IRP_MN_KERNEL_CALL                   0x04 /* a control request of the kernel itself */

/* What a request is about: IRP.Flags */
#define IRP_NOCACHE                     0x0001U
#define IRP_PAGING_IO                   0x0002U
#define IRP_SYNCHRONOUS_API             0x0004U
#define IRP_BUFFERED_IO                 0x0010U
#define IRP_DEALLOCATE_BUFFER           0x0020U
#define IRP_INPUT_OPERATION             0x0040U
#define IRP_SYNCHRONOUS_PAGING_IO       0x0040U
#define IRP_CREATE_OPERATION            0x0080U
#define IRP_READ_OPERATION              0x0100U
#define IRP_WRITE_OPERATION             0x0200U
#define IRP_CLOSE_OPERATION             0x0400U
#define IRP_DEFER_IO_COMPLETION         0x0800U

/* IO_STACK_LOCATION Flags of requests to file systems */
#define SL_FORCE_ACCESS_CHECK                0x01 /* create */
#define SL_OPEN_TARGET_DIRECTORY             0x04
#define SL_CASE_SENSITIVE                    0x80
#define SL_RESTART_SCAN                      0x01 /* folders and extended attributes */
#define SL_RETURN_SINGLE_ENTRY               0x02
#define SL_INDEX_SPECIFIED                   0x04
#define SL_WATCH_TREE                        0x01
#define SL_FAIL_IMMEDIATELY                  0x01 /* locks */
#define SL_EXCLUSIVE_LOCK                    0x02
#define SL_WRITE_THROUGH                     0x04 /* writes */

/* IO_STACK_LOCATION Control flags */
#define SL_PENDING_RETURNED                  0x01
#define SL_INVOKE_ON_CANCEL                  0x20
#define SL_INVOKE_ON_SUCCESS                 0x40
#define SL_INVOKE_ON_ERROR                   0x80

/* Device flags */
#define DO_BUFFERED_IO                  0x00000004U
#define DO_DIRECT_IO                    0x00000010U
#define DO_DEVICE_INITIALIZING          0x00000080U
#define DO_BUS_ENUMERATED_DEVICE        0x00001000U
#define DO_POWER_PAGABLE                0x00002000U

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

/* Driver-visible access and options for a CREATE request. */
typedef struct _IO_SECURITY_CONTEXT {
	PVOID       SecurityQos;
	PVOID       AccessState;
	ACCESS_MASK DesiredAccess;
	ULONG       FullCreateOptions;
} IO_SECURITY_CONTEXT, *PIO_SECURITY_CONTEXT;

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
			PIO_SECURITY_CONTEXT SecurityContext;
			ULONG  Options;
			ULONG  _pad_options;
			USHORT FileAttributes;
			USHORT ShareAccess;
			ULONG  _pad_share;
			ULONG  EaLength;
		} Create;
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
			ULONG  Length;
			ULONG  _pad_len;
			PUNICODE_STRING FileName;
			ULONG  FileInformationClass;
			ULONG  _pad_class;
			ULONG  FileIndex;
		} QueryDirectory;
		struct {
			ULONG  Length;
			ULONG  _pad_len;
			ULONG  CompletionFilter;
			ULONG  _pad_filter;
			ULONG  InformationClass; /* of the Ex */
		} NotifyDirectory;
		struct {
			ULONG  Length;
			ULONG  _pad_len;
			ULONG  InformationClass;
		} Query; /* of a file or a volume, and setting of a volume */
		struct {
			ULONG  Length;
			ULONG  _pad_len;
			ULONG  FileInformationClass;
			ULONG  _pad_class;
			PVOID  FileObject;
			union {
				struct {
					BOOLEAN ReplaceIfExists;
					BOOLEAN AdvanceOnly;
				};
				ULONG  ClusterCount;
				HANDLE DeleteHandle;
			};
		} SetFile;
		struct {
			ULONG  Length;
			ULONG  _pad_len;
			PVOID  EaList;
			ULONG  EaListLength;
			ULONG  _pad_list;
			ULONG  EaIndex;
		} QueryEa;
		struct {
			PLARGE_INTEGER Length;
			ULONG  Key;
			ULONG  _pad_key;
			int64_t ByteOffset;
		} LockControl;
		struct {
			ULONG  SecurityInformation;
			ULONG  _pad_info;
			ULONG  Length;
		} QuerySecurity;
		struct {
			ULONG  SecurityInformation;
			ULONG  _pad_info;
			PVOID  SecurityDescriptor;
		} SetSecurity;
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
		PVOID              IrpExtension;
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

typedef struct _DEVOBJ_EXTENSION {
	int16_t  Type;
	USHORT   Size;
	uint32_t _pad0;
	struct _DEVICE_OBJECT *DeviceObject;
	ULONG    PowerFlags;
	uint32_t _pad1;
	PVOID    Dope;
	ULONG    ExtensionFlags;
	uint32_t _pad2;
	PVOID    DeviceNode;
	struct _DEVICE_OBJECT *AttachedTo;
	LONG     StartIoCount;
	LONG     StartIoKey;
	ULONG    StartIoFlags;
	uint32_t _pad3;
	PVOID    Vpb;
	uint8_t  _nt_tail[0xB0]; /* pad to 0x100 bytes for full Windows 11 DEVOBJ_EXTENSION */
} DEVOBJ_EXTENSION, *PDEVOBJ_EXTENSION;

/*
 * Clean-room x86_64 DEVICE_OBJECT matching standard NT 10.0 field layout
 * (including DeviceObjectExtension at +0x138).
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
	uint8_t  _nt_queue[0x48];
	ULONG    AlignmentRequirement; /* 0x98 */
	uint8_t  _nt_reserved[0x9C];
	PDEVOBJ_EXTENSION DeviceObjectExtension;
	PVOID    Reserved;
	PVOID    _nt_pad_148; /* Windows 11 x64 sizeof(DEVICE_OBJECT) == 0x150 */
} DEVICE_OBJECT, *PDEVICE_OBJECT;
_Static_assert(sizeof(DEVICE_OBJECT) == 0x150, "sizeof(DEVICE_OBJECT) == 0x150");

/*
 * Clean-room x86_64 DRIVER_OBJECT matching standard NT 10.0 field offsets:
 *   +0x00 Type/Size, +0x08 DeviceObject, +0x10 Flags, +0x18 DriverStart,
 *   +0x20 DriverSize, +0x28 DriverSection, +0x30 DriverExtension,
 *   +0x38 DriverName, +0x48 HardwareDatabase, +0x50 FastIoDispatch,
 *   +0x58 DriverInit, +0x60 DriverStartIo, +0x68 DriverUnload,
 *   +0x70 MajorFunction[28]
 */
typedef NTSTATUS (NTAPI *PDRIVER_ADD_DEVICE)(
	struct _DRIVER_OBJECT *DriverObject,
	PDEVICE_OBJECT PhysicalDeviceObject
);

typedef struct _DRIVER_EXTENSION {
	struct _DRIVER_OBJECT *DriverObject;
	PDRIVER_ADD_DEVICE     AddDevice;
	ULONG                  Count;
	uint32_t               _pad0;
	UNICODE_STRING         ServiceKeyName;
	PVOID                  ClientDriverExtension;
	PVOID                  FsFilterCallbacks;
	uint8_t                _nt_tail[0xC8]; /* pad to 0x100 bytes */
} DRIVER_EXTENSION, *PDRIVER_EXTENSION;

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
	PDRIVER_EXTENSION DriverExtension;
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

/* FAST_IO_DISPATCH up to the request that we send. A driver may offer a shorter table. */
typedef BOOLEAN (NTAPI *PFAST_IO_DEVICE_CONTROL)(
	PVOID FileObject, BOOLEAN Wait, PVOID InputBuffer, ULONG InputBufferLength,
	PVOID OutputBuffer, ULONG OutputBufferLength, ULONG IoControlCode,
	PIO_STATUS_BLOCK IoStatus, PDEVICE_OBJECT DeviceObject
);

typedef struct _GB_FAST_IO_DISPATCH {
	ULONG SizeOfFastIoDispatch;
	PVOID FileRoutines[9]; /* FastIoCheckIfPossible to FastIoUnlockAllByKey */
	PFAST_IO_DEVICE_CONTROL FastIoDeviceControl;
} GB_FAST_IO_DISPATCH;

/* FILE_OBJECT.Flags */
#define FO_FILE_OPEN                    0x00000001U
#define FO_SYNCHRONOUS_IO               0x00000002U
#define FO_ALERTABLE_IO                 0x00000004U
#define FO_NO_INTERMEDIATE_BUFFERING    0x00000008U
#define FO_WRITE_THROUGH                0x00000010U
#define FO_SEQUENTIAL_ONLY              0x00000020U
#define FO_CACHE_SUPPORTED              0x00000040U
#define FO_FILE_MODIFIED                0x00001000U
#define FO_FILE_SIZE_CHANGED            0x00002000U
#define FO_CLEANUP_COMPLETE             0x00004000U
#define FO_TEMPORARY_FILE               0x00008000U
#define FO_DELETE_ON_CLOSE              0x00010000U
#define FO_OPENED_CASE_SENSITIVE        0x00020000U
#define FO_HANDLE_CREATED               0x00040000U
#define FO_RANDOM_ACCESS                0x00100000U
#define FO_REMOTE_ORIGIN                0x01000000U

typedef struct _FILE_OBJECT {
	int16_t type;                         /* 0x00: IO_TYPE_FILE (5) */
	int16_t size;                         /* 0x02: sizeof(FILE_OBJECT) = 0xD8 */
	uint32_t _pad0;
	PVOID device_object;              /* 0x08 */
	PVOID vpb;                        /* 0x10 */
	PVOID fs_context;                 /* 0x18 */
	PVOID fs_context2;                /* 0x20 */
	PVOID section_object_pointer;     /* 0x28 */
	PVOID private_cache_map;          /* 0x30 */
	NTSTATUS final_status;            /* 0x38 */
	uint32_t _pad1;
	PVOID related_file_object;        /* 0x40 */
	uint8_t lock_operation;                /* 0x48 */
	uint8_t delete_pending;                /* 0x49 */
	uint8_t read_access;                   /* 0x4A */
	uint8_t write_access;                  /* 0x4B */
	uint8_t delete_access;                 /* 0x4C */
	uint8_t shared_read;                   /* 0x4D */
	uint8_t shared_write;                  /* 0x4E */
	uint8_t shared_delete;                 /* 0x4F */
	uint32_t flags;                        /* 0x50 */
	uint32_t _pad2;
	UNICODE_STRING file_name;         /* 0x58 (16 bytes) */
	int64_t current_byte_offset;          /* 0x68 */
	uint32_t waiters;                      /* 0x70 */
	uint32_t busy;                         /* 0x74 */
	PVOID last_lock;                  /* 0x78 */
	KEVENT lock;                      /* 0x80 (24 bytes) */
	KEVENT event;                     /* 0x98 (24 bytes) */
	PVOID completion_context;         /* 0xB0 */
	uint64_t irp_list_lock;                /* 0xB8 */
	LIST_ENTRY irp_list;              /* 0xC0 (16 bytes) */
	PVOID file_object_extension;      /* 0xD0 */
} FILE_OBJECT, *PFILE_OBJECT;

_Static_assert(sizeof(FILE_OBJECT) == 0xD8, "x64 FILE_OBJECT size");

/* Sanity checks on critical x64 NT 10.0 ABI offsets */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(offsetof(DRIVER_EXTENSION, AddDevice) == 0x08, "DRIVER_EXTENSION.AddDevice offset");
_Static_assert(offsetof(DRIVER_EXTENSION, ServiceKeyName) == 0x18, "DRIVER_EXTENSION.ServiceKeyName offset");
_Static_assert(offsetof(DRIVER_OBJECT, DeviceObject) == 0x08, "DRIVER_OBJECT.DeviceObject offset");
_Static_assert(offsetof(DRIVER_OBJECT, DriverStart) == 0x18, "DRIVER_OBJECT.DriverStart offset");
_Static_assert(offsetof(DRIVER_OBJECT, DriverExtension) == 0x30, "DRIVER_OBJECT.DriverExtension offset");
_Static_assert(offsetof(DRIVER_OBJECT, DriverName) == 0x38, "DRIVER_OBJECT.DriverName offset");
_Static_assert(offsetof(DRIVER_OBJECT, DriverUnload) == 0x68, "DRIVER_OBJECT.DriverUnload offset");
_Static_assert(offsetof(DRIVER_OBJECT, MajorFunction) == 0x70, "DRIVER_OBJECT.MajorFunction offset");
_Static_assert(offsetof(DEVICE_OBJECT, DriverObject) == 0x08, "DEVICE_OBJECT.DriverObject offset");
_Static_assert(offsetof(DEVICE_OBJECT, Flags) == 0x30, "DEVICE_OBJECT.Flags offset");
_Static_assert(offsetof(DEVICE_OBJECT, DeviceExtension) == 0x40, "DEVICE_OBJECT.DeviceExtension offset");
_Static_assert(offsetof(DEVICE_OBJECT, DeviceObjectExtension) == 0x138, "DEVICE_OBJECT.DeviceObjectExtension offset");
_Static_assert(offsetof(DEVOBJ_EXTENSION, AttachedTo) == 0x30, "DEVOBJ_EXTENSION.AttachedTo offset");
_Static_assert(offsetof(IRP, AssociatedIrp) == 0x18, "IRP.AssociatedIrp offset");
_Static_assert(offsetof(IRP, IoStatus) == 0x30, "IRP.IoStatus offset");
_Static_assert(offsetof(IO_STACK_LOCATION, Parameters) == 0x08, "IO_STACK_LOCATION.Parameters offset");
_Static_assert(sizeof(IO_SECURITY_CONTEXT) == 0x18, "IO_SECURITY_CONTEXT size");
_Static_assert(offsetof(IO_SECURITY_CONTEXT, DesiredAccess) == 0x10, "DesiredAccess offset");
_Static_assert(offsetof(IO_STACK_LOCATION, Parameters.Create.FileAttributes) == 0x18, "CREATE attributes");
_Static_assert(offsetof(IO_STACK_LOCATION, Parameters.Create.EaLength) == 0x20, "CREATE EA length");
_Static_assert(offsetof(IRP, Tail.IrpExtension) == 0xC8, "IRP.Tail.Overlay.IrpExtension offset");
_Static_assert(offsetof(IO_STACK_LOCATION, Parameters.QueryDirectory.FileIndex) == 0x20, "QUERY_DIRECTORY FileIndex");
_Static_assert(offsetof(IO_STACK_LOCATION, Parameters.SetFile.DeleteHandle) == 0x20, "SET_INFORMATION DeleteHandle");
_Static_assert(offsetof(IO_STACK_LOCATION, Parameters.LockControl.ByteOffset) == 0x18, "LOCK_CONTROL ByteOffset");
_Static_assert(offsetof(IO_STACK_LOCATION, DeviceObject) == 0x28, "IO_STACK_LOCATION.DeviceObject offset");
#endif

static inline PIO_STACK_LOCATION gb_io_get_current_irp_stack_location(PIRP irp)
{
	return irp->Tail.CurrentStackLocation;
}

/* ---------------- Extended Clean-Room NT 10.0 Kernel Structures ---------------- */

typedef struct _ANSI_STRING {
	USHORT Length;
	USHORT MaximumLength;
	CHAR  *Buffer;
} ANSI_STRING, *PANSI_STRING, STRING, *PSTRING;

typedef struct _CLIENT_ID {
	HANDLE UniqueProcess;
	HANDLE UniqueThread;
} CLIENT_ID, *PCLIENT_ID;

typedef struct _OBJECT_ATTRIBUTES {
	ULONG           Length;
	ULONG           _pad0;
	HANDLE          RootDirectory;
	PUNICODE_STRING ObjectName;
	ULONG           Attributes;
	ULONG           _pad1;
	PVOID           SecurityDescriptor;
	PVOID           SecurityQualityOfService;
} OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;

typedef struct _PROCESSOR_NUMBER {
	USHORT Group;
	UCHAR  Number;
	UCHAR  Reserved;
} PROCESSOR_NUMBER, *PPROCESSOR_NUMBER;

typedef struct _GROUP_AFFINITY {
	ULONG_PTR Mask;
	USHORT    Group;
	USHORT    Reserved[3];
} GROUP_AFFINITY, *PGROUP_AFFINITY;

typedef struct _RTL_OSVERSIONINFOW {
	ULONG dwOSVersionInfoSize;
	ULONG dwMajorVersion;
	ULONG dwMinorVersion;
	ULONG dwBuildNumber;
	ULONG dwPlatformId;
	WCHAR szCSDVersion[128];
} RTL_OSVERSIONINFOW, *PRTL_OSVERSIONINFOW;

typedef struct _RTL_OSVERSIONINFOEXW {
	ULONG  dwOSVersionInfoSize;
	ULONG  dwMajorVersion;
	ULONG  dwMinorVersion;
	ULONG  dwBuildNumber;
	ULONG  dwPlatformId;
	WCHAR  szCSDVersion[128];
	USHORT wServicePackMajor;
	USHORT wServicePackMinor;
	USHORT wSuiteMask;
	UCHAR  wProductType;
	UCHAR  wReserved;
} RTL_OSVERSIONINFOEXW, *PRTL_OSVERSIONINFOEXW;

typedef NTSTATUS (NTAPI *PRTL_QUERY_REGISTRY_ROUTINE)(
	WCHAR *ValueName,
	ULONG  ValueType,
	PVOID  ValueData,
	ULONG  ValueLength,
	PVOID  Context,
	PVOID  EntryContext
);

typedef struct _RTL_QUERY_REGISTRY_TABLE {
	PRTL_QUERY_REGISTRY_ROUTINE QueryRoutine;
	ULONG  Flags;
	ULONG  _pad0;
	WCHAR *Name;
	PVOID  EntryContext;
	ULONG  DefaultType;
	ULONG  _pad1;
	PVOID  DefaultData;
	ULONG  DefaultLength;
	ULONG  _pad2;
} RTL_QUERY_REGISTRY_TABLE, *PRTL_QUERY_REGISTRY_TABLE;

/* Memory Descriptor List (clean-room x64 NT 10.0 layout: 48 bytes) */
typedef struct _MDL {
	struct _MDL *Next;
	SHORT        Size;
	SHORT        MdlFlags;
	USHORT       AllocationProcessorNumber;
	USHORT       Reserved;
	PEPROCESS    Process;
	PVOID        MappedSystemVa;
	PVOID        StartVa;
	ULONG        ByteCount;
	ULONG        ByteOffset;
} MDL, *PMDL;

typedef union _MM_COPY_ADDRESS {
	PVOID            VirtualAddress;
	PHYSICAL_ADDRESS PhysicalAddress;
} MM_COPY_ADDRESS, *PMM_COPY_ADDRESS;

/* Synchronization objects */
typedef struct _KMUTANT {
	DISPATCHER_HEADER Header;
	LIST_ENTRY        MutantListEntry;
	PETHREAD          OwnerThread;
	BOOLEAN           Abandoned;
	UCHAR             ApcDisable;
	UCHAR             _pad[6];
} KMUTANT, *PKMUTANT, KMUTEX, *PKMUTEX;

typedef struct _FAST_MUTEX {
	LONG     Count;
	ULONG    _pad0;
	PVOID    Owner;
	ULONG    Contention;
	ULONG    _pad1;
	KEVENT   Event;
	ULONG    OldIrql;
	ULONG    _pad2;
} FAST_MUTEX, *PFAST_MUTEX;

typedef struct _ERESOURCE {
	LIST_ENTRY SystemResourcesList;
	PVOID      OwnerTable;
	SHORT      ActiveCount;
	USHORT     Flag;
	ULONG      _pad0;
	PVOID      SharedWaiters;
	PVOID      ExclusiveWaiters;
	ULONG_PTR  OwnerEntry[2];
	ULONG      ActiveEntries;
	ULONG      ContentionCount;
	ULONG      NumberOfSharedWaiters;
	ULONG      NumberOfExclusiveWaiters;
	PVOID      Address;
	KSPIN_LOCK SpinLock;
} ERESOURCE, *PERESOURCE;

typedef struct _KDPC *PKDPC;
typedef void (NTAPI *PKDEFERRED_ROUTINE)(
	PKDPC Dpc,
	PVOID DeferredContext,
	PVOID SystemArgument1,
	PVOID SystemArgument2
);

typedef struct _KDPC {
	UCHAR              Type;
	UCHAR              Importance;
	USHORT             Number;            /* one more than the processor that the driver has chosen, or 0 */
	ULONG              _pad0;
	struct _KDPC      *DpcListEntry;      /* SINGLE_LIST_ENTRY (8 bytes on x64) */
	ULONG_PTR          ProcessorHistory;
	PKDEFERRED_ROUTINE DeferredRoutine;
	PVOID              DeferredContext;
	PVOID              SystemArgument1;
	PVOID              SystemArgument2;
	PVOID              DpcData;
} KDPC;
_Static_assert(sizeof(KDPC) == 0x40, "KDPC must match Windows x64 ABI (64 bytes)");

typedef struct _KTIMER {
	DISPATCHER_HEADER Header;
	ULONGLONG         DueTime;
	LIST_ENTRY        TimerListEntry;
	PKDPC             Dpc;
	ULONG             Processor;
	ULONG             Period;
} KTIMER, *PKTIMER;

typedef PVOID (NTAPI *PALLOCATE_FUNCTION)(
	ULONG  PoolType,
	SIZE_T NumberOfBytes,
	ULONG  Tag
);

typedef void (NTAPI *PFREE_FUNCTION)(
	PVOID Buffer
);

typedef struct _NPAGED_LOOKASIDE_LIST {
	ULONGLONG          ListHead[2];
	USHORT             Depth;
	USHORT             MaximumDepth;
	ULONG              TotalAllocates;
	ULONG              AllocateMisses;
	ULONG              TotalFrees;
	ULONG              FreeMisses;
	ULONG              Type;
	ULONG              Tag;
	ULONG              Size;
	PALLOCATE_FUNCTION Allocate;
	PFREE_FUNCTION     Free;
	LIST_ENTRY         ListEntry;
	ULONG              LastTotalAllocates;
	ULONG              LastAllocateMisses;
	ULONG              Future[2];
	KSPIN_LOCK         Lock;
} NPAGED_LOOKASIDE_LIST, *PNPAGED_LOOKASIDE_LIST;

typedef struct _KLOCK_QUEUE_HANDLE {
	PVOID      LockQueueNext;
	KSPIN_LOCK *LockQueueLock;
	KIRQL      OldIrql;
	UCHAR      _pad[7];
} KLOCK_QUEUE_HANDLE, *PKLOCK_QUEUE_HANDLE;

/* Process / Thread / Image notification callbacks */
typedef void (NTAPI *PKSTART_ROUTINE)(PVOID StartContext);

typedef void (NTAPI *PCREATE_PROCESS_NOTIFY_ROUTINE)(
	HANDLE  ParentId,
	HANDLE  ProcessId,
	BOOLEAN Create
);

typedef struct _PS_CREATE_NOTIFY_INFO {
	SIZE_T          Size;
	ULONG           Flags;
	ULONG           _pad0;
	HANDLE          ParentProcessId;
	CLIENT_ID       CreatingThreadId;
	PVOID           FileObject;
	PUNICODE_STRING ImageFileName;
	PUNICODE_STRING CommandLine;
	NTSTATUS        CreationStatus;
	ULONG           _pad1;
} PS_CREATE_NOTIFY_INFO, *PPS_CREATE_NOTIFY_INFO;

typedef void (NTAPI *PCREATE_PROCESS_NOTIFY_ROUTINE_EX)(
	PEPROCESS              Process,
	HANDLE                 ProcessId,
	PPS_CREATE_NOTIFY_INFO CreateInfo
);

typedef void (NTAPI *PCREATE_THREAD_NOTIFY_ROUTINE)(
	HANDLE  ProcessId,
	HANDLE  ThreadId,
	BOOLEAN Create
);

typedef struct _IMAGE_INFO {
	ULONG_PTR Properties;
	PVOID     ImageBase;
	ULONG     ImageSelector;
	ULONG     _pad0;
	SIZE_T    ImageSize;
	ULONG     ImageSectionNumber;
	ULONG     _pad1;
} IMAGE_INFO, *PIMAGE_INFO;

#define IMAGE_ADDRESSING_MODE_64BIT 3U
#define IMAGE_INFO_EXTENDED         0x400U /* in Properties: it is part of the structure below */

typedef struct _IMAGE_INFO_EX {
	SIZE_T     Size;
	IMAGE_INFO ImageInfo;
	PVOID      FileObject;
} IMAGE_INFO_EX;

typedef void (NTAPI *PLOAD_IMAGE_NOTIFY_ROUTINE)(
	PUNICODE_STRING FullImageName,
	HANDLE          ProcessId,
	PIMAGE_INFO     ImageInfo
);

/* Object Manager callbacks */
typedef ULONG OB_PREOP_CALLBACK_STATUS;

typedef struct _OB_PRE_OPERATION_INFORMATION {
	ULONG        Operation;
	ULONG        Flags;
	PVOID        Object;
	POBJECT_TYPE ObjectType;
	PVOID        CallContext;
	PVOID        Parameters;
} OB_PRE_OPERATION_INFORMATION, *POB_PRE_OPERATION_INFORMATION;

typedef struct _OB_POST_OPERATION_INFORMATION {
	ULONG        Operation;
	ULONG        Flags;
	PVOID        Object;
	POBJECT_TYPE ObjectType;
	PVOID        CallContext;
	NTSTATUS     ReturnStatus;
	ULONG        _pad0;
	PVOID        Parameters;
} OB_POST_OPERATION_INFORMATION, *POB_POST_OPERATION_INFORMATION;

typedef OB_PREOP_CALLBACK_STATUS (NTAPI *POB_PRE_OPERATION_CALLBACK)(
	PVOID                         RegistrationContext,
	POB_PRE_OPERATION_INFORMATION OperationInformation
);

typedef void (NTAPI *POB_POST_OPERATION_CALLBACK)(
	PVOID                          RegistrationContext,
	POB_POST_OPERATION_INFORMATION OperationInformation
);

typedef struct _OB_OPERATION_REGISTRATION {
	POBJECT_TYPE               *ObjectType;
	ULONG                       Operations;
	ULONG                       _pad0;
	POB_PRE_OPERATION_CALLBACK  PreOperation;
	POB_POST_OPERATION_CALLBACK PostOperation;
} OB_OPERATION_REGISTRATION, *POB_OPERATION_REGISTRATION;

typedef struct _OB_CALLBACK_REGISTRATION {
	USHORT                     Version;
	USHORT                     OperationRegistrationCount;
	ULONG                      _pad0;
	UNICODE_STRING             Altitude;
	PVOID                      RegistrationContext;
	POB_OPERATION_REGISTRATION OperationRegistration;
} OB_CALLBACK_REGISTRATION, *POB_CALLBACK_REGISTRATION;

/* Memory / Process / System / Registry query info structures */
typedef struct _MEMORY_BASIC_INFORMATION {
	PVOID  BaseAddress;
	PVOID  AllocationBase;
	ULONG  AllocationProtect;
	USHORT PartitionId;
	USHORT _pad0;
	SIZE_T RegionSize;
	ULONG  State;
	ULONG  Protect;
	ULONG  Type;
	ULONG  _pad1;
} MEMORY_BASIC_INFORMATION, *PMEMORY_BASIC_INFORMATION;

typedef struct _PROCESS_BASIC_INFORMATION {
	NTSTATUS  ExitStatus;
	ULONG     _pad0;
	PVOID     PebBaseAddress;
	ULONG_PTR AffinityMask;
	KPRIORITY BasePriority;
	ULONG     _pad1;
	ULONG_PTR UniqueProcessId;
	ULONG_PTR InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION, *PPROCESS_BASIC_INFORMATION;

typedef struct _RTL_PROCESS_MODULE_INFORMATION {
	HANDLE Section;
	PVOID  MappedBase;
	PVOID  ImageBase;
	ULONG  ImageSize;
	ULONG  Flags;
	USHORT LoadOrderIndex;
	USHORT InitOrderIndex;
	USHORT LoadCount;
	USHORT OffsetToFileName;
	UCHAR  FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION, *PRTL_PROCESS_MODULE_INFORMATION;

/*
 * An array at the end of a structure that Windows declares with one entry, and that can have more. The size of the structure counts one.
 * Kernels with UBSAN report every other entry otherwise.
 */
#ifdef __KERNEL__
#define GB_ONE_OR_MORE(type, name)            \
	union {                               \
		type name##First;             \
		DECLARE_FLEX_ARRAY(type, name); \
	}
#else
#define GB_ONE_OR_MORE(type, name) type name[1]
#endif

typedef struct _RTL_PROCESS_MODULES {
	ULONG                          NumberOfModules;
	ULONG                          _pad0;
	GB_ONE_OR_MORE(RTL_PROCESS_MODULE_INFORMATION, Modules);
} RTL_PROCESS_MODULES, *PRTL_PROCESS_MODULES;

typedef struct _SYSTEM_PROCESS_INFORMATION {
	ULONG          NextEntryOffset;
	ULONG          NumberOfThreads;
	LARGE_INTEGER  WorkingSetPrivateSize;
	ULONG          HardFaultCount;
	ULONG          NumberOfThreadsHighWatermark;
	ULONGLONG      CycleTime;
	LARGE_INTEGER  CreateTime;
	LARGE_INTEGER  UserTime;
	LARGE_INTEGER  KernelTime;
	UNICODE_STRING ImageName;
	KPRIORITY      BasePriority;
	ULONG          _pad0;
	HANDLE         UniqueProcessId;
	HANDLE         InheritedFromUniqueProcessId;
	ULONG          HandleCount;
	ULONG          SessionId;
	ULONG_PTR      UniqueProcessKey;
	SIZE_T         PeakVirtualSize;
	SIZE_T         VirtualSize;
	ULONG          PageFaultCount;
	ULONG          _pad1;
	SIZE_T         PeakWorkingSetSize;
	SIZE_T         WorkingSetSize;
	SIZE_T         QuotaPeakPagedPoolUsage;
	SIZE_T         QuotaPagedPoolUsage;
	SIZE_T         QuotaPeakNonPagedPoolUsage;
	SIZE_T         QuotaNonPagedPoolUsage;
	SIZE_T         PagefileUsage;
	SIZE_T         PeakPagefileUsage;
	SIZE_T         PrivatePageCount;
	LARGE_INTEGER  ReadOperationCount;
	LARGE_INTEGER  WriteOperationCount;
	LARGE_INTEGER  OtherOperationCount;
	LARGE_INTEGER  ReadTransferCount;
	LARGE_INTEGER  WriteTransferCount;
	LARGE_INTEGER  OtherTransferCount;
} SYSTEM_PROCESS_INFORMATION, *PSYSTEM_PROCESS_INFORMATION;

typedef struct _SYSTEM_THREAD_INFORMATION {
	LARGE_INTEGER KernelTime;
	LARGE_INTEGER UserTime;
	LARGE_INTEGER CreateTime;
	ULONG         WaitTime;
	ULONG         _pad0;
	PVOID         StartAddress;
	CLIENT_ID     ClientId;
	KPRIORITY     Priority;
	KPRIORITY     BasePriority;
	ULONG         ContextSwitches;
	ULONG         ThreadState;
	ULONG         WaitReason;
	ULONG         _pad1;
} SYSTEM_THREAD_INFORMATION, *PSYSTEM_THREAD_INFORMATION;

typedef struct _KEY_VALUE_BASIC_INFORMATION {
	ULONG TitleIndex;
	ULONG Type;
	ULONG NameLength;
	GB_ONE_OR_MORE(WCHAR, Name);
} KEY_VALUE_BASIC_INFORMATION, *PKEY_VALUE_BASIC_INFORMATION;

typedef struct _KEY_VALUE_FULL_INFORMATION {
	ULONG TitleIndex;
	ULONG Type;
	ULONG DataOffset;
	ULONG DataLength;
	ULONG NameLength;
	GB_ONE_OR_MORE(WCHAR, Name);
} KEY_VALUE_FULL_INFORMATION, *PKEY_VALUE_FULL_INFORMATION;

typedef struct _KEY_VALUE_PARTIAL_INFORMATION {
	ULONG TitleIndex;
	ULONG Type;
	ULONG DataLength;
	GB_ONE_OR_MORE(UCHAR, Data);
} KEY_VALUE_PARTIAL_INFORMATION, *PKEY_VALUE_PARTIAL_INFORMATION;

/* Semaphores, APC state, SLists, PushLocks, Rundown, Guarded Mutex */
typedef struct _KSEMAPHORE {
	DISPATCHER_HEADER Header;
	LONG              Limit;
	ULONG             _pad0;
} KSEMAPHORE, *PKSEMAPHORE;

typedef struct _KAPC *PKAPC;
typedef void (NTAPI *PKNORMAL_ROUTINE)(PVOID NormalContext, PVOID SystemArgument1, PVOID SystemArgument2);
typedef void (NTAPI *PKKERNEL_ROUTINE)(PKAPC Apc, PKNORMAL_ROUTINE *NormalRoutine, PVOID *NormalContext, PVOID *SystemArgument1,
				       PVOID *SystemArgument2);
typedef void (NTAPI *PKRUNDOWN_ROUTINE)(PKAPC Apc);

typedef struct _KAPC {
	UCHAR             Type;
	UCHAR             SpareByte0;
	UCHAR             Size;
	UCHAR             SpareByte1;
	ULONG             SpareLong0;
	PETHREAD          Thread;
	LIST_ENTRY        ApcListEntry;
	PKKERNEL_ROUTINE  KernelRoutine;
	PKRUNDOWN_ROUTINE RundownRoutine;
	PKNORMAL_ROUTINE  NormalRoutine;
	PVOID             NormalContext;
	PVOID             SystemArgument1;
	PVOID             SystemArgument2;
	CCHAR             ApcStateIndex;
	KPROCESSOR_MODE   ApcMode;
	BOOLEAN           Inserted;
} KAPC;
_Static_assert(sizeof(KAPC) == 0x58, "sizeof(KAPC) == 0x58");

typedef struct _KAPC_STATE {
	LIST_ENTRY ApcListHead[2];
	PEPROCESS  Process;
	UCHAR      InProgressFlags;
	UCHAR      KernelApcPending;
	UCHAR      UserApcPendingAll;
	UCHAR      _pad[5];
} KAPC_STATE, *PKAPC_STATE;

typedef struct _SLIST_ENTRY {
	struct _SLIST_ENTRY *Next;
} SLIST_ENTRY, *PSLIST_ENTRY;

typedef struct _SLIST_HEADER {
	ULONGLONG Alignment;
	ULONGLONG Region;
} __attribute__((aligned(16))) SLIST_HEADER, *PSLIST_HEADER;

typedef ULONG_PTR EX_PUSH_LOCK, *PEX_PUSH_LOCK;
typedef LONG      EX_SPIN_LOCK, *PEX_SPIN_LOCK;
typedef FAST_MUTEX KGUARDED_MUTEX, *PKGUARDED_MUTEX;

typedef union _EX_RUNDOWN_REF {
	ULONG_PTR Count;
	PVOID     Ptr;
} EX_RUNDOWN_REF, *PEX_RUNDOWN_REF;

typedef struct _GUID {
	ULONG  Data1;
	USHORT Data2;
	USHORT Data3;
	UCHAR  Data4[8];
} GUID, *PGUID;

typedef struct _RTL_BITMAP {
	ULONG  SizeOfBitMap;
	ULONG  _pad0;
	PULONG Buffer;
} RTL_BITMAP, *PRTL_BITMAP;

typedef PVOID (NTAPI *PALLOCATE_FUNCTION_EX)(
	ULONG  PoolType,
	SIZE_T NumberOfBytes,
	ULONG  Tag,
	PVOID  Lookaside
);

typedef void (NTAPI *PFREE_FUNCTION_EX)(
	PVOID Buffer,
	PVOID Lookaside
);

typedef struct _LOOKASIDE_LIST_EX {
	ULONGLONG             ListHead[2];
	USHORT                Depth;
	USHORT                MaximumDepth;
	ULONG                 TotalAllocates;
	ULONG                 AllocateMisses;
	ULONG                 TotalFrees;
	ULONG                 FreeMisses;
	ULONG                 Type;
	ULONG                 Tag;
	ULONG                 Size;
	PALLOCATE_FUNCTION_EX AllocateEx;
	PFREE_FUNCTION_EX     FreeEx;
	LIST_ENTRY            ListEntry;
	ULONG                 LastTotalAllocates;
	ULONG                 LastAllocateMisses;
	ULONG                 LastAllocateHits;
	ULONG                 Future;
} LOOKASIDE_LIST_EX, *PLOOKASIDE_LIST_EX;

typedef struct _IO_REMOVE_LOCK_COMMON_BLOCK {
	BOOLEAN Removed;
	BOOLEAN Reserved[3];
	LONG    IoCount;
	KEVENT  RemoveEvent;
} IO_REMOVE_LOCK_COMMON_BLOCK;

typedef struct _IO_REMOVE_LOCK {
	IO_REMOVE_LOCK_COMMON_BLOCK Common;
} IO_REMOVE_LOCK, *PIO_REMOVE_LOCK;

typedef void (NTAPI *PWORKER_THREAD_ROUTINE)(PVOID Parameter);

typedef struct _WORK_QUEUE_ITEM {
	LIST_ENTRY             List;
	PWORKER_THREAD_ROUTINE WorkerRoutine;
	PVOID                  Parameter;
} WORK_QUEUE_ITEM, *PWORK_QUEUE_ITEM;

typedef void (NTAPI *PIO_WORKITEM_ROUTINE)(
	PDEVICE_OBJECT DeviceObject,
	PVOID          Context
);

typedef void (NTAPI *PIO_WORKITEM_ROUTINE_EX)(
	PVOID IoObject,
	PVOID Context,
	PVOID IoWorkItem
);

typedef void (NTAPI *PEXT_CALLBACK)(
	PVOID Timer,
	PVOID Context
);

typedef void (NTAPI *PEXT_DELETE_CALLBACK)(
	PVOID Context
);

typedef struct _EXT_DELETE_PARAMETERS {
	ULONG                Version;
	ULONG                Reserved;
	PEXT_DELETE_CALLBACK DeleteCallback;
	PVOID                DeleteContext;
} EXT_DELETE_PARAMETERS, *PEXT_DELETE_PARAMETERS;

typedef void (NTAPI *PCALLBACK_FUNCTION)(
	PVOID CallbackContext,
	PVOID Argument1,
	PVOID Argument2
);

/* Security descriptors, ACLs, ACEs, SIDs */
#define SECURITY_DESCRIPTOR_REVISION    1
#define ACL_REVISION                    2
#define SID_REVISION                    1
#define SE_DACL_PRESENT                 0x0004U
#define SE_DACL_DEFAULTED               0x0008U
#define SE_SELF_RELATIVE                0x8000U
#define ACCESS_ALLOWED_ACE_TYPE         0

typedef struct _SID_IDENTIFIER_AUTHORITY {
	UCHAR Value[6];
} SID_IDENTIFIER_AUTHORITY, *PSID_IDENTIFIER_AUTHORITY;

typedef struct _SID {
	UCHAR                    Revision;
	UCHAR                    SubAuthorityCount;
	SID_IDENTIFIER_AUTHORITY IdentifierAuthority;
	GB_ONE_OR_MORE(ULONG, SubAuthority);
} SID, *PSID;

typedef struct _ACL {
	UCHAR  AclRevision;
	UCHAR  Sbz1;
	USHORT AclSize;
	USHORT AceCount;
	USHORT Sbz2;
} ACL, *PACL;

typedef struct _ACE_HEADER {
	UCHAR  AceType;
	UCHAR  AceFlags;
	USHORT AceSize;
} ACE_HEADER, *PACE_HEADER;

typedef struct _ACCESS_ALLOWED_ACE {
	ACE_HEADER  Header;
	ACCESS_MASK Mask;
	ULONG       SidStart;
} ACCESS_ALLOWED_ACE, *PACCESS_ALLOWED_ACE;

typedef struct _SECURITY_DESCRIPTOR {
	UCHAR  Revision;
	UCHAR  Sbz1;
	USHORT Control;
	ULONG  _pad0;
	PVOID  Owner;
	PVOID  Group;
	PACL   Sacl;
	PACL   Dacl;
} SECURITY_DESCRIPTOR, *PSECURITY_DESCRIPTOR;

/* File information structs for ZwQueryInformationFile */
typedef struct _FILE_BASIC_INFORMATION {
	LARGE_INTEGER CreationTime;
	LARGE_INTEGER LastAccessTime;
	LARGE_INTEGER LastWriteTime;
	LARGE_INTEGER ChangeTime;
	ULONG         FileAttributes;
	ULONG         _pad0;
} FILE_BASIC_INFORMATION, *PFILE_BASIC_INFORMATION;

typedef struct _FILE_STANDARD_INFORMATION {
	LARGE_INTEGER AllocationSize;
	LARGE_INTEGER EndOfFile;
	ULONG         NumberOfLinks;
	BOOLEAN       DeletePending;
	BOOLEAN       Directory;
	UCHAR         _pad0[2];
} FILE_STANDARD_INFORMATION, *PFILE_STANDARD_INFORMATION;

typedef struct _FILE_POSITION_INFORMATION {
	LARGE_INTEGER CurrentByteOffset;
} FILE_POSITION_INFORMATION, *PFILE_POSITION_INFORMATION;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(MDL) == 48, "x64 MDL size");
_Static_assert(sizeof(OBJECT_ATTRIBUTES) == 48, "x64 OBJECT_ATTRIBUTES size");
_Static_assert(sizeof(MEMORY_BASIC_INFORMATION) == 48, "x64 MEMORY_BASIC_INFORMATION size");
_Static_assert(sizeof(PROCESS_BASIC_INFORMATION) == 48, "x64 PROCESS_BASIC_INFORMATION size");
_Static_assert(sizeof(KAPC_STATE) == 48, "x64 KAPC_STATE size");
_Static_assert(sizeof(SLIST_HEADER) == 16, "x64 SLIST_HEADER size");
_Static_assert(sizeof(GUID) == 16, "x64 GUID size");
_Static_assert(sizeof(SECURITY_DESCRIPTOR) == 40, "x64 SECURITY_DESCRIPTOR size");
#endif

#endif /* _GLASSBONE_NT_ABI_H */
