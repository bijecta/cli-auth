using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.Storage.Internal;

// Reads, atomically replaces, and removes opaque record files in one trusted private directory (ADR 0008).
// It knows nothing about record contents, so plaintext and protected stores share it. Callers hold the session lease.
internal sealed class SessionRecordFiles(string directory, Func<string, CancellationToken, Task>? beforePublish)
{
    internal const int MaxRecordBytes = 1024 * 1024;

    private const UnixFileMode FileModePermissions = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    internal string Directory { get; } = directory;

    /// <summary>Returns the file's bytes, or null when the directory or file is missing. Never creates the directory.</summary>
    internal async ValueTask<byte[]?> ReadAsync(string fileName, CancellationToken ct)
    {
        try
        {
            if (!StorageLocation.EnsureTrustedDirectory(Directory, create: false)) { return null; }
            var path = PathOf(fileName);
            StorageLocation.RejectLink(path);
            await using var stream = new FileStream(path, new FileStreamOptions
            {
                Mode = FileMode.Open,
                Access = FileAccess.Read,
                Share = FileShare.Read | FileShare.Delete,
                Options = FileOptions.Asynchronous | FileOptions.SequentialScan
            });
            // A file readable or writable by others may have been exposed or planted (ADR 0008).
            StorageLocation.RequirePrivateFile(stream);
            if (stream.Length > MaxRecordBytes)
            {
                throw new CliAuthException(AuthErrorCode.StorageCorrupt);
            }
            using var buffer = new MemoryStream();
            var chunk = new byte[8192];
            int count;
            while ((count = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) != 0)
            {
                if (buffer.Length + count > MaxRecordBytes)
                {
                    throw new CliAuthException(AuthErrorCode.StorageCorrupt);
                }
                buffer.Write(chunk, 0, count);
            }
            ct.ThrowIfCancellationRequested();
            return buffer.ToArray();
        }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            throw new CliAuthException(AuthErrorCode.StorageUnavailable);
        }
    }

    /// <summary>Stages and flushes the complete contents, then replaces the destination file.</summary>
    /// <remarks>Cancellation is observed before publication. A successful replacement is the commit boundary.</remarks>
    internal async ValueTask WriteAsync(string fileName, ReadOnlyMemory<byte> contents, CancellationToken ct)
    {
        string? temporaryPath = null;
        var ownsTemporary = false;
        var published = false;
        try
        {
            StorageLocation.EnsureTrustedDirectory(Directory, create: true);
            temporaryPath = Path.Combine(Directory, $".{Stem(fileName)}.{Guid.NewGuid():N}.tmp");
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                Options = FileOptions.Asynchronous
            };
            // The staged file becomes the destination, retaining its restrictive Unix creation mode.
            if (!OperatingSystem.IsWindows()) { options.UnixCreateMode = FileModePermissions; }
            await using (var stream = new FileStream(temporaryPath, options))
            {
                ownsTemporary = true;
                await stream.WriteAsync(contents, ct).ConfigureAwait(false);
                ct.ThrowIfCancellationRequested();
                // FlushAsync alone does not request a disk flush. Flushing this size-limited payload is synchronous.
                stream.Flush(flushToDisk: true);
            }
            // Close the handle before publication, including on Windows.
            if (beforePublish is not null) { await beforePublish(temporaryPath, ct).ConfigureAwait(false); }
            ct.ThrowIfCancellationRequested();
            if (OperatingSystem.IsWindows())
            {
                WindowsFilePublication.Publish(temporaryPath, PathOf(fileName));
            }
            else
            {
                System.IO.File.Move(temporaryPath, PathOf(fileName), overwrite: true);
            }
            published = true;
            // Do not report cancellation after a successful publication as though no commit occurred.
            // Under the lease no cooperating writer is staging this file, so older staging files are orphans.
            DeleteOrphanedStagingFiles(fileName);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            throw new CliAuthException(AuthErrorCode.StorageUnavailable);
        }
        finally
        {
            if (ownsTemporary && !published)
            {
                // Only delete the file this attempt created; never mask the original operation failure.
                try { System.IO.File.Delete(temporaryPath!); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
            }
        }
    }

    /// <summary>Removes the file without reading it, then its orphaned staging files; a missing file succeeds.</summary>
    /// <remarks>
    /// Removal of the file is the commit boundary; orphan cleanup afterwards is best effort. Location checks are
    /// skipped: removing our record is always safe, even from an insecure directory.
    /// </remarks>
    internal ValueTask DeleteAsync(string fileName, CancellationToken ct)
    {
        try
        {
            System.IO.File.Delete(PathOf(fileName));
        }
        catch (DirectoryNotFoundException) { return ValueTask.CompletedTask; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            throw new CliAuthException(AuthErrorCode.StorageUnavailable);
        }
        // Logout is committed. Do not report cancellation or cleanup failure as though it were not.
        DeleteOrphanedStagingFiles(fileName);
        return ValueTask.CompletedTask;
    }

    // Interrupted writes can leave credential-bearing staging files. Under the lease protocol no
    // cooperating writer is staging this file; an uncoordinated writer's open file is simply skipped.
    private void DeleteOrphanedStagingFiles(string fileName)
    {
        try
        {
            foreach (var path in System.IO.Directory.EnumerateFiles(Directory, $".{Stem(fileName)}.*.tmp"))
            {
                if (!IsStagingFileName(Path.GetFileName(path), fileName)) { continue; }
                try { System.IO.File.Delete(path); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
    }

    // Exactly ".<file name without extension>.<32 lowercase hex>.tmp", as produced by WriteAsync.
    internal static bool IsStagingFileName(string name, string fileName)
    {
        var prefix = "." + Stem(fileName) + ".";
        const string Suffix = ".tmp";
        if (name.Length != prefix.Length + 32 + Suffix.Length ||
            !name.StartsWith(prefix, StringComparison.Ordinal) || !name.EndsWith(Suffix, StringComparison.Ordinal))
        {
            return false;
        }
        return name.AsSpan(prefix.Length, 32).IndexOfAnyExcept("0123456789abcdef") < 0;
    }

    private static string Stem(string fileName) => Path.GetFileNameWithoutExtension(fileName);

    private string PathOf(string fileName) => Path.Combine(Directory, fileName);
}
