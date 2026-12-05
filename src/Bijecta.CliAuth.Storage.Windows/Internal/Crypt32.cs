using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace Bijecta.CliAuth.Storage.Windows.Internal;

/// <summary>
/// Protects or unprotects bytes for the current user; returns null with the Win32 error code on failure. The input
/// stays owned by the caller; the returned array is new and owned by the caller.
/// </summary>
internal delegate byte[]? DpapiTransform(byte[] input, out int error);

/// <summary>DPAPI for the current user (ADR 0011, "Platform key storage"), without UI and with a fixed entropy.</summary>
[SupportedOSPlatform("windows")]
internal static unsafe partial class Crypt32
{
    internal const int ErrorInvalidData = 13;
    internal const int NteBadData = unchecked((int)0x80090005);
    internal const int NteBadKeyState = unchecked((int)0x8009000B); // A blob from another user or machine.

    private const int CryptProtectUiForbidden = 0x1;

    private static ReadOnlySpan<byte> Entropy => "Bijecta.CliAuth.StoreKey/v1"u8;

    /// <summary><c>CryptProtectData</c> with <c>CRYPTPROTECT_UI_FORBIDDEN</c>.</summary>
    internal static byte[]? Protect(byte[] input, out int error) => Transform(input, protect: true, out error);

    /// <summary><c>CryptUnprotectData</c> with <c>CRYPTPROTECT_UI_FORBIDDEN</c>.</summary>
    internal static byte[]? Unprotect(byte[] input, out int error) => Transform(input, protect: false, out error);

    private static byte[]? Transform(byte[] input, bool protect, out int error)
    {
        ArgumentNullException.ThrowIfNull(input);
        DataBlob output = default;
        try
        {
            fixed (byte* inputBytes = input)
            fixed (byte* entropyBytes = Entropy)
            {
                var dataIn = new DataBlob { Size = (uint)input.Length, Data = inputBytes };
                var entropy = new DataBlob { Size = (uint)Entropy.Length, Data = entropyBytes };
                var succeeded = protect
                    ? CryptProtectData(&dataIn, null, &entropy, null, null, CryptProtectUiForbidden, &output)
                    : CryptUnprotectData(&dataIn, null, &entropy, null, null, CryptProtectUiForbidden, &output);
                if (!succeeded)
                {
                    error = Marshal.GetLastPInvokeError();
                    return null;
                }
            }
            error = 0;
            return new ReadOnlySpan<byte>(output.Data, checked((int)output.Size)).ToArray();
        }
        finally
        {
            if (output.Data is not null)
            {
                // An unprotected output is the key itself: clear the native copy before releasing it.
                CryptographicOperations.ZeroMemory(new Span<byte>(output.Data, (int)output.Size));
                LocalFree(output.Data);
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        internal uint Size;
        internal byte* Data;
    }

    [LibraryImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptProtectData(DataBlob* dataIn, char* description, DataBlob* entropy,
        void* reserved, void* prompt, int flags, DataBlob* dataOut);

    [LibraryImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptUnprotectData(DataBlob* dataIn, char** description, DataBlob* entropy,
        void* reserved, void* prompt, int flags, DataBlob* dataOut);

    [LibraryImport("kernel32.dll")]
    private static partial void* LocalFree(void* memory);
}
