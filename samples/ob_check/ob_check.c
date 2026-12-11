/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Checks glassbone's object manager from a real PE64 driver: object types
 * with Windows procedures, named objects, kernel and process handles,
 * OBJ_OPENIF, and that the last reference runs the DeleteProcedure.
 */
#include <stdint.h>
#include <stddef.h>

#include "../../kernel/nt_abi.h"

#define DECLSPEC_IMPORT __declspec(dllimport)

/* _OBJECT_TYPE_INITIALIZER (0x78 bytes) */
typedef struct {
	USHORT Length;
	USHORT ObjectTypeFlags;
	ULONG  ObjectTypeCode;
	ULONG  InvalidAttributes;
	ULONG  GenericMapping[4];
	ULONG  ValidAccessMask;
	ULONG  RetainAccess;
	ULONG  PoolType;
	ULONG  DefaultPagedPoolCharge;
	ULONG  DefaultNonPagedPoolCharge;
	PVOID  DumpProcedure;
	PVOID  OpenProcedure;
	PVOID  CloseProcedure;
	PVOID  DeleteProcedure;
	PVOID  ParseProcedure;
	PVOID  SecurityProcedure;
	PVOID  QueryNameProcedure;
	PVOID  OkayToCloseProcedure;
	ULONG  WaitObjectFlagMask;
	USHORT WaitObjectFlagOffset;
	USHORT WaitObjectPointerOffset;
} OBJECT_TYPE_INITIALIZER;

typedef struct {
	PVOID          Directory;
	UNICODE_STRING Name;
	LONG           ReferenceCount;
	ULONG          Reserved;
} OBJECT_HEADER_NAME_INFO;

DECLSPEC_IMPORT ULONG NTAPI DbgPrint(const char *fmt, ...);
DECLSPEC_IMPORT NTSTATUS NTAPI ObCreateObjectType(PUNICODE_STRING name,
						 OBJECT_TYPE_INITIALIZER *init, PVOID reserved,
						 POBJECT_TYPE *type);
DECLSPEC_IMPORT NTSTATUS NTAPI ObCreateObject(KPROCESSOR_MODE probe, POBJECT_TYPE type,
					     POBJECT_ATTRIBUTES attrs, KPROCESSOR_MODE owner,
					     PVOID parse, ULONG size, ULONG paged, ULONG nonpaged,
					     PVOID *object);
DECLSPEC_IMPORT NTSTATUS NTAPI ObInsertObject(PVOID object, PVOID access_state,
					     ACCESS_MASK access, ULONG bias, PVOID *new_object,
					     PHANDLE handle);
DECLSPEC_IMPORT OBJECT_HEADER_NAME_INFO *NTAPI ObQueryNameInfo(PVOID object);
DECLSPEC_IMPORT NTSTATUS NTAPI ObReferenceObjectByHandle(HANDLE handle, ULONG access,
							POBJECT_TYPE type, KPROCESSOR_MODE mode,
							PVOID *object, PVOID info);
DECLSPEC_IMPORT POBJECT_TYPE NTAPI ObGetObjectType(PVOID object);
DECLSPEC_IMPORT LONG_PTR NTAPI ObfDereferenceObject(PVOID object);
DECLSPEC_IMPORT NTSTATUS NTAPI ZwClose(HANDLE handle);

#define OBJ_CASE_INSENSITIVE 0x40
#define OBJ_OPENIF           0x80
#define OBJ_KERNEL_HANDLE    0x200
#define STATUS_OBJECT_NAME_EXISTS ((NTSTATUS)0x40000000L)
#define STATUS_OBJECT_NAME_COLLISION ((NTSTATUS)0xC0000035L)
#define TEST_BODY_SIZE 64
#define TEST_MARK 0x4f424a43 /* 'OBJC' */

static int g_failures;
static int g_deleted;
static int g_opened;
static int g_closed;

static void check(int ok, const char *what)
{
	DbgPrint("ob_check.sys: %s %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok)
		g_failures++;
}

static void NTAPI TestDelete(PVOID object)
{
	if (*(ULONG *)object == TEST_MARK)
		g_deleted++;
}

static NTSTATUS NTAPI TestOpen(ULONG reason, KPROCESSOR_MODE mode, PEPROCESS process,
			       PVOID object, ACCESS_MASK *granted, ULONG handle_count)
{
	(void)reason; (void)mode; (void)process; (void)object; (void)granted; (void)handle_count;
	g_opened++;
	return STATUS_SUCCESS;
}

static void NTAPI TestClose(PEPROCESS process, PVOID object, ULONG_PTR process_handles,
			    ULONG_PTR system_handles)
{
	(void)process; (void)object; (void)process_handles; (void)system_handles;
	g_closed++;
}

static void init_name(PUNICODE_STRING s, const WCHAR *w)
{
	USHORT n = 0;

	while (w[n])
		n++;
	s->Buffer = (WCHAR *)w;
	s->Length = (USHORT)(n * sizeof(WCHAR));
	s->MaximumLength = s->Length;
}

static void check_objects(ULONG handle_attributes, const WCHAR *path, const char *what)
{
	static POBJECT_TYPE type;
	OBJECT_TYPE_INITIALIZER init = { 0 };
	OBJECT_ATTRIBUTES attrs = { 0 };
	UNICODE_STRING type_name, name;
	OBJECT_HEADER_NAME_INFO *ni;
	PVOID object = NULL, again = NULL, by_handle = NULL;
	HANDLE handle = NULL, handle2 = NULL;
	NTSTATUS st;

	DbgPrint("ob_check.sys: --- %s\n", what);
	if (!type) {
		init_name(&type_name, L"GlassboneTest");
		init.Length = sizeof(init);
		init.DeleteProcedure = TestDelete;
		init.OpenProcedure = TestOpen;
		init.CloseProcedure = TestClose;
		check(ObCreateObjectType(&type_name, &init, NULL, &type) == STATUS_SUCCESS && type,
		      "ObCreateObjectType");
	}
	init_name(&name, path);
	attrs.Length = sizeof(attrs);
	attrs.ObjectName = &name;
	attrs.Attributes = OBJ_CASE_INSENSITIVE | OBJ_OPENIF | handle_attributes;

	st = ObCreateObject(KernelMode, type, &attrs, KernelMode, NULL, TEST_BODY_SIZE, 0, 0,
			    &object);
	check(st == STATUS_SUCCESS && object, "ObCreateObject");
	if (!object)
		return;
	*(ULONG *)object = TEST_MARK;
	st = ObInsertObject(object, NULL, 0, 0, NULL, &handle);
	check(st == STATUS_SUCCESS && handle, "ObInsertObject gives a handle");
	check(((handle_attributes & OBJ_KERNEL_HANDLE) != 0) == ((intptr_t)handle < 0),
	      "kernel handles carry the kernel bit, process handles do not");
	check(g_opened == 1, "the type's OpenProcedure ran");

	st = ObReferenceObjectByHandle(handle, 0, type, KernelMode, &by_handle, NULL);
	check(st == STATUS_SUCCESS && by_handle == object, "ObReferenceObjectByHandle");
	check(ObGetObjectType(object) == type, "ObGetObjectType");
	ni = ObQueryNameInfo(object);
	check(ni && ni->Name.Length == 6 * sizeof(WCHAR) && ni->Name.Buffer[0] == 'G',
	      "ObQueryNameInfo has the last path component");

	/* A second create with OBJ_OPENIF opens the existing object */
	st = ObCreateObject(KernelMode, type, &attrs, KernelMode, NULL, TEST_BODY_SIZE, 0, 0,
			    &again);
	if (st == STATUS_SUCCESS) {
		*(ULONG *)again = TEST_MARK;
		st = ObInsertObject(again, NULL, 0, 0, &again, &handle2);
		check(st == STATUS_OBJECT_NAME_EXISTS && again == object,
		      "OBJ_OPENIF opens the existing named object");
		if (again)
			ObfDereferenceObject(again);
	}
	check(g_deleted == 1, "the discarded duplicate was deleted");
	if (handle2)
		ZwClose(handle2);

	check(ZwClose(handle) == STATUS_SUCCESS, "ZwClose");
	check(g_closed == 2, "the type's CloseProcedure ran for each handle");
	check(g_deleted == 1, "a referenced object survives its last handle");
	ObfDereferenceObject(by_handle);
	check(g_deleted == 2, "the last reference runs the DeleteProcedure");
	check(ZwClose(handle) != STATUS_SUCCESS, "a closed handle is invalid");
	g_opened = g_closed = g_deleted = 0;
}

static void NTAPI ObCheckUnload(PDRIVER_OBJECT drv_obj)
{
	(void)drv_obj;
}

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT drv_obj, PUNICODE_STRING reg_path)
{
	(void)reg_path;

	drv_obj->DriverUnload = ObCheckUnload;
	check_objects(OBJ_KERNEL_HANDLE, L"\\KernelObjects\\GbTest", "kernel handle");
	check_objects(0, L"\\KernelObjects\\GbTest", "process handle, same name after delete");
	DbgPrint("ob_check.sys: %d failures\n", g_failures);
	return g_failures ? STATUS_UNSUCCESSFUL : STATUS_SUCCESS;
}
