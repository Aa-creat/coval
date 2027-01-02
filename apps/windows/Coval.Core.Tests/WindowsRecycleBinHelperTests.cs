using Coval.Capabilities;
using Coval.Core.Protocol;
using Xunit;

namespace Coval.Core.Tests;

public sealed class WindowsRecycleBinHelperTests
{
    [Fact]
    public void NormalizeForShell_StripsExtendedPrefixAndTrailingSlash()
    {
        string raw = @"\\?\C:\Temp\CovalRecycleTest\";
        string normalized = WindowsRecycleBinHelper.NormalizeForShell(raw);
        Assert.Equal(@"C:\Temp\CovalRecycleTest", normalized);
    }

    [Fact]
    public void TryMoveToRecycleBin_NonExistentPath_SucceedsIdempotently()
    {
        string missing = Path.Combine(Path.GetTempPath(), $"coval-missing-{Guid.NewGuid():N}.tmp");
        bool ok = WindowsRecycleBinHelper.TryMoveToRecycleBin(missing, out string? error);
        Assert.True(ok);
        Assert.Null(error);
    }

    [Fact]
    public void TryMoveToRecycleBin_RejectsBlankPath()
    {
        bool ok = WindowsRecycleBinHelper.TryMoveToRecycleBin("   ", out string? error);
        Assert.False(ok);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void TryMoveToRecycleBin_MovesFileAndDirectoryOutOfOrigin()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"coval-recycle-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            string file = Path.Combine(tempRoot, "sample.txt");
            File.WriteAllText(file, "coval recycle bin test");

            bool fileOk = WindowsRecycleBinHelper.TryMoveToRecycleBin(file, out string? fileErr);
            Assert.True(fileOk, fileErr);
            Assert.False(File.Exists(file));

            string subDir = Path.Combine(tempRoot, "nested");
            Directory.CreateDirectory(subDir);
            File.WriteAllText(Path.Combine(subDir, "inside.txt"), "inside");

            bool dirOk = WindowsRecycleBinHelper.TryMoveToRecycleBin(subDir, out string? dirErr);
            Assert.True(dirOk, dirErr);
            Assert.False(Directory.Exists(subDir));
        }
        finally
        {
            try { if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void MutateLocalPath_Delete_RejectsProtectedRootPath()
    {
        VfsMutateResultPayload res = SingleSyncRootManager.MutateLocalPath(new VfsMutateRequestPayload("delete", "/C"));
        Assert.False(res.Ok);
        Assert.Contains("禁止删除", res.Error);
    }
}
