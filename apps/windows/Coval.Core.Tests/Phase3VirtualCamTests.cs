using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Coval.Core.Media;
using Coval.Platform.Windows;
using Xunit;

namespace Coval.Core.Tests;

public sealed class Phase3VirtualCamTests
{
    [Fact]
    public async Task CvmdVirtualCamFrame_RoundTrip_PreservesNv12PayloadAndDimensions()
    {
        int w = 64;
        int h = 48;
        int nv12Len = VirtualCamRingProtocol.ComputeNv12FrameBytes(w, h);
        byte[] nv12 = new byte[nv12Len];
        for (int i = 0; i < nv12.Length; i++) nv12[i] = (byte)((i * 7) & 0xFF);

        CvmdVideoFrame frame = CvmdStreamProtocol.CreateVirtualCamNv12Frame(w, h, 987_654L, nv12);
        Assert.True(CvmdStreamProtocol.IsVirtualCamFrame(frame.Flags));
        Assert.False(CvmdStreamProtocol.IsVirtualMicFrame(frame.Flags));

        using var ms = new MemoryStream();
        await CvmdStreamProtocol.WriteFrameAsync(ms, frame, CancellationToken.None);
        ms.Position = 0;

        CvmdVideoFrame? decoded = await CvmdStreamProtocol.ReadFrameAsync(ms, CancellationToken.None);
        Assert.NotNull(decoded);
        Assert.True(CvmdStreamProtocol.IsVirtualCamFrame(decoded.Value.Flags));
        Assert.Equal(w, decoded.Value.Width);
        Assert.Equal(h, decoded.Value.Height);
        Assert.Equal(nv12, decoded.Value.Payload);
    }

    [Fact]
    public void VirtualCamRingProtocol_WriteAndReadLatestNv12Frame_MatchesByteForByte()
    {
        int w = 160;
        int h = 120;
        int stride = VirtualCamRingProtocol.ComputeNv12FrameBytes(w, h);
        byte[] ring = new byte[VirtualCamRingProtocol.ComputeTotalRingBytes(w, h)];
        VirtualCamRingProtocol.InitializeHeader(ring, w, h);

        byte[] frame1 = new byte[stride];
        byte[] frame2 = new byte[stride];
        Array.Fill(frame1, (byte)0x33);
        Array.Fill(frame2, (byte)0x7A);

        long seq = VirtualCamRingProtocol.WriteNv12Frame(ring, frame1, w, h, 1000L, 0L);
        seq = VirtualCamRingProtocol.WriteNv12Frame(ring, frame2, w, h, 2000L, seq);
        Assert.Equal(2L, seq);

        byte[] readBack = new byte[stride];
        bool ok = VirtualCamRingProtocol.TryReadLatestNv12Frame(ring, readBack, out long readSeq, out long readTs);
        Assert.True(ok);
        Assert.Equal(2L, readSeq);
        Assert.Equal(2000L, readTs);
        Assert.Equal(frame2, readBack);
    }

    [Fact]
    public void VirtualCamRegistrar_Lifecycle_InjectsNonceAndSidStartsAndCleansUpOnDispose()
    {
        var ops = new RecordingVirtualCameraOps();
        var registrar = new VirtualCamRegistrar(ops);

        bool created = registrar.TryCreateSessionCamera("Coval Phone Camera", "nonce-abc123", "S-1-5-21-1001", out string status);

        Assert.True(created);
        Assert.True(registrar.IsSystemCameraCreated);
        Assert.Contains("已向系统注册并启动", status);
        Assert.Equal(
            [
                "Create:Coval Phone Camera",
                $"AddProperty:{VirtualCamHost.DevPropCategoryGuid}:{VirtualCamHost.DevPropPidSessionNonce}=nonce-abc123",
                $"AddProperty:{VirtualCamHost.DevPropCategoryGuid}:{VirtualCamHost.DevPropPidUserSid}=S-1-5-21-1001",
                "Start"
            ],
            ops.Calls);

        registrar.Dispose();
        Assert.False(registrar.IsSystemCameraCreated);
        Assert.Equal(
            [
                "Create:Coval Phone Camera",
                $"AddProperty:{VirtualCamHost.DevPropCategoryGuid}:{VirtualCamHost.DevPropPidSessionNonce}=nonce-abc123",
                $"AddProperty:{VirtualCamHost.DevPropCategoryGuid}:{VirtualCamHost.DevPropPidUserSid}=S-1-5-21-1001",
                "Start",
                "Stop",
                "Remove",
                "Shutdown",
                "Release"
            ],
            ops.Calls);
    }

    [Fact]
    public void VirtualCamRegistrar_StartFailure_RollsBackWithoutCallingStop()
    {
        var ops = new RecordingVirtualCameraOps { StartHr = unchecked((int)0x80070005) };
        using var registrar = new VirtualCamRegistrar(ops);

        bool created = registrar.TryCreateSessionCamera("Coval Phone Camera", "nonce-xyz", "S-1-5-21-1002", out string status);

        Assert.False(created);
        Assert.False(registrar.IsSystemCameraCreated);
        Assert.Contains("0x80070005", status);
        Assert.Equal(
            [
                "Create:Coval Phone Camera",
                $"AddProperty:{VirtualCamHost.DevPropCategoryGuid}:{VirtualCamHost.DevPropPidSessionNonce}=nonce-xyz",
                $"AddProperty:{VirtualCamHost.DevPropCategoryGuid}:{VirtualCamHost.DevPropPidUserSid}=S-1-5-21-1002",
                "Start",
                "Remove",
                "Shutdown",
                "Release"
            ],
            ops.Calls);
    }

    [Fact]
    public void VirtualCamRegistrar_MissingCredentials_FailsBeforeCreate()
    {
        var ops = new RecordingVirtualCameraOps();
        using var registrar = new VirtualCamRegistrar(ops);

        bool created = registrar.TryCreateSessionCamera("Coval Phone Camera", "", "S-1-5-21-1001", out _);

        Assert.False(created);
        Assert.Empty(ops.Calls);
    }

    [Fact]
    public unsafe void VirtualCamRegistrar_VTableInvokers_HitExactSlotsAndMarshalUtf16DevProp()
    {
        SyntheticVTableState.Reset();
        nint* vtbl = stackalloc nint[44];
        for (int i = 0; i < 44; i++) vtbl[i] = 0;
        vtbl[VirtualCamRegistrar.VTableSlotAddProperty] = (nint)(delegate* unmanaged[Stdcall]<nint, DevPropKey*, uint, byte*, uint, int>)&SyntheticAddProperty;
        vtbl[VirtualCamRegistrar.VTableSlotStart] = (nint)(delegate* unmanaged[Stdcall]<nint, nint, int>)&SyntheticStart;
        vtbl[VirtualCamRegistrar.VTableSlotStop] = (nint)(delegate* unmanaged[Stdcall]<nint, int>)&SyntheticStop;
        vtbl[VirtualCamRegistrar.VTableSlotRemove] = (nint)(delegate* unmanaged[Stdcall]<nint, int>)&SyntheticRemove;
        vtbl[VirtualCamRegistrar.VTableSlotShutdown] = (nint)(delegate* unmanaged[Stdcall]<nint, int>)&SyntheticShutdown;

        nint fakeObjVtblPtr = (nint)vtbl;
        nint fakeThis = (nint)(&fakeObjVtblPtr);

        var key = new DevPropKey { Fmtid = VirtualCamHost.DevPropCategoryGuid, Pid = VirtualCamHost.DevPropPidSessionNonce };
        Assert.Equal(0, VirtualCamRegistrar.InvokeAddStringProperty(fakeThis, in key, "deadbeef"));
        Assert.Equal(0, VirtualCamRegistrar.InvokeStart(fakeThis));
        Assert.Equal(0, VirtualCamRegistrar.InvokeStop(fakeThis));
        Assert.Equal(0, VirtualCamRegistrar.InvokeRemove(fakeThis));
        Assert.Equal(0, VirtualCamRegistrar.InvokeShutdown(fakeThis));

        Assert.Equal(VirtualCamHost.DevPropCategoryGuid, SyntheticVTableState.LastFmtid);
        Assert.Equal(VirtualCamHost.DevPropPidSessionNonce, SyntheticVTableState.LastPid);
        Assert.Equal(VirtualCamRegistrar.DevPropTypeString, SyntheticVTableState.LastPropType);
        Assert.Equal("deadbeef", SyntheticVTableState.LastValue);
        Assert.Equal((uint)(("deadbeef".Length + 1) * sizeof(char)), SyntheticVTableState.LastByteLen);
        Assert.Equal(1, SyntheticVTableState.StartCount);
        Assert.Equal(1, SyntheticVTableState.StopCount);
        Assert.Equal(1, SyntheticVTableState.RemoveCount);
        Assert.Equal(1, SyntheticVTableState.ShutdownCount);
    }

    private static class SyntheticVTableState
    {
        public static Guid LastFmtid;
        public static uint LastPid;
        public static uint LastPropType;
        public static uint LastByteLen;
        public static string? LastValue;
        public static int StartCount;
        public static int StopCount;
        public static int RemoveCount;
        public static int ShutdownCount;

        public static void Reset()
        {
            LastFmtid = Guid.Empty;
            LastPid = 0;
            LastPropType = 0;
            LastByteLen = 0;
            LastValue = null;
            StartCount = 0;
            StopCount = 0;
            RemoveCount = 0;
            ShutdownCount = 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe int SyntheticAddProperty(nint self, DevPropKey* key, uint propType, byte* data, uint cbData)
    {
        SyntheticVTableState.LastFmtid = key->Fmtid;
        SyntheticVTableState.LastPid = key->Pid;
        SyntheticVTableState.LastPropType = propType;
        SyntheticVTableState.LastByteLen = cbData;
        SyntheticVTableState.LastValue = Marshal.PtrToStringUni((nint)data);
        return 0;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int SyntheticStart(nint self, nint callback)
    {
        SyntheticVTableState.StartCount++;
        return 0;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int SyntheticStop(nint self)
    {
        SyntheticVTableState.StopCount++;
        return 0;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int SyntheticRemove(nint self)
    {
        SyntheticVTableState.RemoveCount++;
        return 0;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int SyntheticShutdown(nint self)
    {
        SyntheticVTableState.ShutdownCount++;
        return 0;
    }

    private sealed class RecordingVirtualCameraOps : IVirtualCameraNativeOps
    {
        public List<string> Calls { get; } = [];
        public int StartHr { get; init; }

        public bool IsOsApiAvailable() => true;
        public bool IsComSourceRegistered() => true;

        public int CreateVirtualCamera(string friendlyName, string sourceClsid, out nint virtualCamera)
        {
            Calls.Add($"Create:{friendlyName}");
            virtualCamera = new nint(0x1234);
            return 0;
        }

        public int AddStringProperty(nint virtualCamera, in DevPropKey key, string value)
        {
            Calls.Add($"AddProperty:{key.Fmtid}:{key.Pid}={value}");
            return 0;
        }

        public int Start(nint virtualCamera)
        {
            Calls.Add("Start");
            return StartHr;
        }

        public int Stop(nint virtualCamera)
        {
            Calls.Add("Stop");
            return 0;
        }

        public int Remove(nint virtualCamera)
        {
            Calls.Add("Remove");
            return 0;
        }

        public int Shutdown(nint virtualCamera)
        {
            Calls.Add("Shutdown");
            return 0;
        }

        public void Release(nint virtualCamera) => Calls.Add("Release");
    }
}
