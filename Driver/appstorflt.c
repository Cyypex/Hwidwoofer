#include <ntddk.h>
#include <ntddstor.h>
#include "ioctl.h"

#define APPSTORFLT_TAG 'tfiH'

static SIZE_T CountStrA(const CHAR* p, SIZE_T cap) {
    SIZE_T i = 0;
    while (i < cap && p[i] != '\0') ++i;
    return i;
}

typedef struct _APPSTORFLT_GLOBAL {
    PDRIVER_OBJECT DriverObject;
    PDEVICE_OBJECT ControlDevice;
    UNICODE_STRING SymLink;
    CHAR DiskSerial[64];
    BOOLEAN DiskSerialSet;
    CHAR SysSerial[64];
    CHAR BoardSerial[64];
    CHAR SysUuid[64];
    BOOLEAN SmbiosPatched;
    LONG DiskIntercepts;
    FAST_MUTEX Lock;
} APPSTORFLT_GLOBAL, *PAPPSTORFLT_GLOBAL;

static APPSTORFLT_GLOBAL g;

typedef struct _FILTER_EXT {
    PDEVICE_OBJECT NextLower;
    BOOLEAN IsStorageFilter;
} FILTER_EXT, *PFILTER_EXT;

NTSTATUS SmbiosPatchPhysical(PCCH sysSerial, PCCH boardSerial, PCCH sysUuid);

static NTSTATUS CompletionRoutine(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Context);

    if (Irp->PendingReturned) {
        IoMarkIrpPending(Irp);
    }

    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL &&
        sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_STORAGE_QUERY_PROPERTY &&
        NT_SUCCESS(Irp->IoStatus.Status))
    {
        PSTORAGE_PROPERTY_QUERY q = (PSTORAGE_PROPERTY_QUERY)Irp->AssociatedIrp.SystemBuffer;
        if (q && q->PropertyId == StorageDeviceProperty && Irp->IoStatus.Information >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
            PSTORAGE_DEVICE_DESCRIPTOR d = (PSTORAGE_DEVICE_DESCRIPTOR)Irp->AssociatedIrp.SystemBuffer;
            ExAcquireFastMutex(&g.Lock);
            BOOLEAN have = g.DiskSerialSet;
            CHAR buf[64];
            RtlCopyMemory(buf, g.DiskSerial, sizeof(buf));
            ExReleaseFastMutex(&g.Lock);

            // d->Size is set by the lower driver, not the OS. If d->Size exceeds the
            // actual system-buffer length the completion wrote, trusting room = d->Size -
            // d->SerialNumberOffset lets us scribble past the buffer tail. Cap by the real
            // bytes-returned value Information.
            ULONG_PTR info = Irp->IoStatus.Information;
            if (have && d->SerialNumberOffset != 0 &&
                d->SerialNumberOffset < d->Size &&
                d->Size <= info)
            {
                PCHAR serial = (PCHAR)d + d->SerialNumberOffset;
                SIZE_T room = info - d->SerialNumberOffset;
                SIZE_T len = CountStrA(buf, sizeof(buf));
                if (len + 1 <= room) {
                    RtlZeroMemory(serial, room);
                    RtlCopyMemory(serial, buf, len);
                    InterlockedIncrement(&g.DiskIntercepts);
                }
            }
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS FilterDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PFILTER_EXT ext = (PFILTER_EXT)DeviceObject->DeviceExtension;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);

    if (ext && ext->IsStorageFilter && ext->NextLower) {
        if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL &&
            sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_STORAGE_QUERY_PROPERTY)
        {
            IoCopyCurrentIrpStackLocationToNext(Irp);
            IoSetCompletionRoutine(Irp, CompletionRoutine, NULL, TRUE, TRUE, TRUE);
            return IoCallDriver(ext->NextLower, Irp);
        }
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(ext->NextLower, Irp);
    }

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS ControlDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS st = STATUS_SUCCESS;
    ULONG_PTR info = 0;

    switch (sp->MajorFunction) {
    case IRP_MJ_CREATE:
    case IRP_MJ_CLOSE:
    case IRP_MJ_CLEANUP:
        break;

    case IRP_MJ_DEVICE_CONTROL: {
        ULONG code = sp->Parameters.DeviceIoControl.IoControlCode;
        ULONG inLen = sp->Parameters.DeviceIoControl.InputBufferLength;
        PVOID buf = Irp->AssociatedIrp.SystemBuffer;

        switch (code) {
        case IOCTL_APPSTORFLT_PING:
            info = 0;
            break;

        case IOCTL_APPSTORFLT_SET_DISK_SERIAL:
            if (buf && inLen >= sizeof(APPSTORFLT_DISK_SERIAL)) {
                PAPPSTORFLT_DISK_SERIAL p = (PAPPSTORFLT_DISK_SERIAL)buf;
                SIZE_T copy = sizeof(g.DiskSerial) - 1;
                if (sizeof(p->Serial) < copy) copy = sizeof(p->Serial);
                ExAcquireFastMutex(&g.Lock);
                RtlZeroMemory(g.DiskSerial, sizeof(g.DiskSerial));
                RtlCopyMemory(g.DiskSerial, p->Serial, copy);
                g.DiskSerialSet = TRUE;
                ExReleaseFastMutex(&g.Lock);
            } else st = STATUS_INVALID_PARAMETER;
            break;

        case IOCTL_APPSTORFLT_SET_SMBIOS_SERIALS:
            if (buf && inLen >= sizeof(APPSTORFLT_SMBIOS_SERIALS)) {
                PAPPSTORFLT_SMBIOS_SERIALS p = (PAPPSTORFLT_SMBIOS_SERIALS)buf;
                // Hold the lock across the patch call: MmMapIoSpace runs at PASSIVE_LEVEL and
                // fast mutex only disables APCs, so blocking I/O underneath is fine. Serializes
                // concurrent patches that otherwise double-map the same physical page.
                ExAcquireFastMutex(&g.Lock);
                RtlCopyMemory(g.SysSerial,   p->SystemSerial,    sizeof(g.SysSerial));
                RtlCopyMemory(g.BoardSerial, p->BaseboardSerial, sizeof(g.BoardSerial));
                RtlCopyMemory(g.SysUuid,     p->SystemUuid,      sizeof(g.SysUuid));
                NTSTATUS sp_st = SmbiosPatchPhysical(p->SystemSerial, p->BaseboardSerial, p->SystemUuid);
                InterlockedExchange((LONG*)&g.SmbiosPatched, NT_SUCCESS(sp_st) ? 1 : 0);
                ExReleaseFastMutex(&g.Lock);
                st = sp_st;
            } else st = STATUS_INVALID_PARAMETER;
            break;

        case IOCTL_APPSTORFLT_STATUS:
            if (buf && sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(APPSTORFLT_STATUS)) {
                PAPPSTORFLT_STATUS s = (PAPPSTORFLT_STATUS)buf;
                RtlZeroMemory(s, sizeof(*s));
                s->Loaded = 1;
                s->StorageFilterAttached = 1;
                s->SmbiosPatched = g.SmbiosPatched ? 1 : 0;
                s->DiskIntercepts = (ULONG)g.DiskIntercepts;
                ExAcquireFastMutex(&g.Lock);
                RtlCopyMemory(s->CurrentDiskSerial,   g.DiskSerial, sizeof(s->CurrentDiskSerial));
                RtlCopyMemory(s->CurrentSystemSerial, g.SysSerial,  sizeof(s->CurrentSystemSerial));
                ExReleaseFastMutex(&g.Lock);
                info = sizeof(APPSTORFLT_STATUS);
            } else st = STATUS_BUFFER_TOO_SMALL;
            break;

        default:
            st = STATUS_INVALID_DEVICE_REQUEST;
            break;
        }
        break;
    }
    default:
        st = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = st;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return st;
}

static NTSTATUS AddDevice(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT PhysicalDeviceObject)
{
    PDEVICE_OBJECT filter = NULL;
    NTSTATUS st = IoCreateDevice(DriverObject, sizeof(FILTER_EXT),
        NULL, FILE_DEVICE_DISK, FILE_DEVICE_SECURE_OPEN, FALSE, &filter);
    if (!NT_SUCCESS(st)) return st;

    PFILTER_EXT ext = (PFILTER_EXT)filter->DeviceExtension;
    RtlZeroMemory(ext, sizeof(*ext));
    ext->IsStorageFilter = TRUE;
    ext->NextLower = IoAttachDeviceToDeviceStack(filter, PhysicalDeviceObject);
    if (!ext->NextLower) {
        IoDeleteDevice(filter);
        return STATUS_NO_SUCH_DEVICE;
    }
    filter->Flags |= ext->NextLower->Flags & (DO_DIRECT_IO | DO_BUFFERED_IO | DO_POWER_PAGABLE);
    filter->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}

static VOID DriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    IoDeleteSymbolicLink(&g.SymLink);
    if (g.ControlDevice) IoDeleteDevice(g.ControlDevice);
}

static NTSTATUS TopDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    if (DeviceObject == g.ControlDevice) return ControlDispatch(DeviceObject, Irp);
    return FilterDispatch(DeviceObject, Irp);
}

static NTSTATUS PnpDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PFILTER_EXT ext = (PFILTER_EXT)DeviceObject->DeviceExtension;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);

    if (DeviceObject == g.ControlDevice) {
        Irp->IoStatus.Status = STATUS_SUCCESS;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    if (sp->MinorFunction == IRP_MN_REMOVE_DEVICE) {
        IoSkipCurrentIrpStackLocation(Irp);
        NTSTATUS st = IoCallDriver(ext->NextLower, Irp);
        IoDetachDevice(ext->NextLower);
        IoDeleteDevice(DeviceObject);
        return st;
    }

    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->NextLower, Irp);
}

static NTSTATUS PowerDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PFILTER_EXT ext = (PFILTER_EXT)DeviceObject->DeviceExtension;
    if (DeviceObject == g.ControlDevice) {
        PoStartNextPowerIrp(Irp);
        Irp->IoStatus.Status = STATUS_SUCCESS;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }
    PoStartNextPowerIrp(Irp);
    IoSkipCurrentIrpStackLocation(Irp);
    return PoCallDriver(ext->NextLower, Irp);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    RtlZeroMemory(&g, sizeof(g));
    g.DriverObject = DriverObject;
    ExInitializeFastMutex(&g.Lock);

    UNICODE_STRING devName;
    RtlInitUnicodeString(&devName, APPSTORFLT_DEVICE);
    NTSTATUS st = IoCreateDevice(DriverObject, 0, &devName,
        APPSTORFLT_DEVICE_TYPE, FILE_DEVICE_SECURE_OPEN, FALSE, &g.ControlDevice);
    if (!NT_SUCCESS(st)) return st;

    RtlInitUnicodeString(&g.SymLink, APPSTORFLT_SYMLINK);
    st = IoCreateSymbolicLink(&g.SymLink, &devName);
    if (!NT_SUCCESS(st)) {
        IoDeleteDevice(g.ControlDevice);
        return st;
    }

    for (ULONG i = 0; i < IRP_MJ_MAXIMUM_FUNCTION; ++i)
        DriverObject->MajorFunction[i] = TopDispatch;
    DriverObject->MajorFunction[IRP_MJ_PNP] = PnpDispatch;
    DriverObject->MajorFunction[IRP_MJ_POWER] = PowerDispatch;
    DriverObject->DriverExtension->AddDevice = AddDevice;
    DriverObject->DriverUnload = DriverUnload;

    return STATUS_SUCCESS;
}
