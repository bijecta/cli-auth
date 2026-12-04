using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.Storage.MacOS.Internal;

/// <summary>Finds a generic password's data: an <c>OSStatus</c>, and on success a new array owned by the caller.</summary>
internal delegate int KeychainRead(string service, string account, out byte[]? data);

/// <summary>Adds a generic password; <paramref name="data"/> stays owned by the caller. Returns an <c>OSStatus</c>.</summary>
internal delegate int KeychainAdd(string service, string account, string label, byte[] data);

/// <summary>Replaces a generic password's data; <paramref name="data"/> stays owned by the caller.</summary>
internal delegate int KeychainUpdate(string service, string account, byte[] data);

/// <summary>Deletes a generic password. Returns an <c>OSStatus</c>.</summary>
internal delegate int KeychainDelete(string service, string account);

/// <summary>
/// The default keychain's status: a non-zero <c>OSStatus</c> when there is no default keychain or it cannot report its
/// status, else zero with the <c>SecKeychainStatus</c> bits.
/// </summary>
internal delegate int KeychainDefaultStatus(out uint keychainStatus);

/// <summary>The keychain operations a protector uses: Security.framework, or substitutes in tests.</summary>
[SupportedOSPlatform("macos")]
internal sealed record KeychainOperations(KeychainRead Read, KeychainAdd Add, KeychainUpdate Update,
    KeychainDelete Delete, KeychainDefaultStatus DefaultStatus)
{
    internal static KeychainOperations Native { get; } = new(SecurityFramework.Read, SecurityFramework.Add,
        SecurityFramework.Update, SecurityFramework.Delete, SecurityFramework.DefaultStatus);
}

/// <summary>
/// Generic passwords in the default (login) keychain through Security.framework (ADR 0011, "Platform key storage"),
/// with default access control and no authentication-UI override. Every CoreFoundation object created or copied here
/// is released before returning; the Security and CoreFoundation constants are read once from the frameworks.
/// </summary>
[SupportedOSPlatform("macos")]
internal static unsafe partial class SecurityFramework
{
    internal const int ErrSecSuccess = 0;
    internal const int ErrSecItemNotFound = -25300;
    internal const int ErrSecDuplicateItem = -25299;
    internal const int ErrSecInteractionNotAllowed = -25308;
    internal const uint UnlockStateStatus = 1; // kSecUnlockStateStatus

    // A successful lookup whose result is not CFData; reported like any other failure.
    private const int ErrSecDecode = -26275;
    private const int ErrSecNoDefaultKeychain = -25307;
    private const uint CFStringEncodingUtf8 = 0x08000100;

    private const string SecurityPath = "/System/Library/Frameworks/Security.framework/Security";
    private const string CoreFoundationPath = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";

    /// <summary><c>SecItemCopyMatching</c> for one item's data.</summary>
    internal static int Read(string service, string account, out byte[]? data)
    {
        data = null;
        var owned = new CFObjects();
        try
        {
            var query = owned.Dictionary(
                (Constants.Class, Constants.ClassGenericPassword),
                (Constants.AttrService, owned.String(service)),
                (Constants.AttrAccount, owned.String(account)),
                (Constants.ReturnData, Constants.BooleanTrue),
                (Constants.MatchLimit, Constants.MatchLimitOne));
            nint result = 0;
            var status = SecItemCopyMatching(query, &result);
            owned.Add(result); // Copy rule: released in finally, so the key's CF copy lives no longer than needed.
            if (status != ErrSecSuccess) { return status; }
            if (result == 0 || CFGetTypeID(result) != CFDataGetTypeID()) { return ErrSecDecode; }
            var length = checked((int)CFDataGetLength(result));
            // Copied straight into the returned array: no intermediate buffer to clear. The CFData's bytes belong to CF.
            data = new ReadOnlySpan<byte>(CFDataGetBytePtr(result), length).ToArray();
            return ErrSecSuccess;
        }
        finally
        {
            owned.Release();
        }
    }

    /// <summary><c>SecItemAdd</c> of a generic password with default access control.</summary>
    internal static int Add(string service, string account, string label, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var owned = new CFObjects();
        try
        {
            var attributes = owned.Dictionary(
                (Constants.Class, Constants.ClassGenericPassword),
                (Constants.AttrService, owned.String(service)),
                (Constants.AttrAccount, owned.String(account)),
                (Constants.AttrLabel, owned.String(label)),
                (Constants.ValueData, owned.Data(data)));
            return SecItemAdd(attributes, null);
        }
        finally
        {
            owned.Release();
        }
    }

    /// <summary><c>SecItemUpdate</c> of a generic password's data.</summary>
    internal static int Update(string service, string account, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var owned = new CFObjects();
        try
        {
            var query = owned.Dictionary(
                (Constants.Class, Constants.ClassGenericPassword),
                (Constants.AttrService, owned.String(service)),
                (Constants.AttrAccount, owned.String(account)));
            var changes = owned.Dictionary((Constants.ValueData, owned.Data(data)));
            return SecItemUpdate(query, changes);
        }
        finally
        {
            owned.Release();
        }
    }

    /// <summary><c>SecItemDelete</c> of a generic password.</summary>
    internal static int Delete(string service, string account)
    {
        var owned = new CFObjects();
        try
        {
            var query = owned.Dictionary(
                (Constants.Class, Constants.ClassGenericPassword),
                (Constants.AttrService, owned.String(service)),
                (Constants.AttrAccount, owned.String(account)));
            return SecItemDelete(query);
        }
        finally
        {
            owned.Release();
        }
    }

    /// <summary><c>SecKeychainCopyDefault</c>, then <c>SecKeychainGetStatus</c>. Neither prompts.</summary>
    internal static int DefaultStatus(out uint keychainStatus)
    {
        keychainStatus = 0;
        nint keychain = 0;
        try
        {
            var status = SecKeychainCopyDefault(&keychain);
            if (status != ErrSecSuccess) { return status; }
            if (keychain == 0) { return ErrSecNoDefaultKeychain; }
            uint bits = 0;
            status = SecKeychainGetStatus(keychain, &bits);
            keychainStatus = bits;
            return status;
        }
        finally
        {
            if (keychain != 0) { CFRelease(keychain); }
        }
    }

    // The CoreFoundation objects one call creates (Create rule) or receives (Copy rule), released together.
    private sealed class CFObjects
    {
        private readonly List<nint> _objects = [];

        internal void Add(nint cf)
        {
            if (cf != 0) { _objects.Add(cf); }
        }

        internal nint String(string value)
        {
            var bytes = Encoding.UTF8.GetBytes(value);
            fixed (byte* pointer = bytes)
            {
                return Created(CFStringCreateWithBytes(0, pointer, bytes.Length, CFStringEncodingUtf8, 0));
            }
        }

        // CFDataCreate copies the bytes into CF memory; the caller's array is left as it was.
        internal nint Data(byte[] value)
        {
            fixed (byte* pointer = value)
            {
                return Created(CFDataCreate(0, pointer, value.Length));
            }
        }

        // The dictionary retains its keys and values (the CFType callbacks), so each stays owned by this list too.
        internal nint Dictionary(params ReadOnlySpan<(nint Key, nint Value)> entries)
        {
            Span<nint> keys = stackalloc nint[entries.Length];
            Span<nint> values = stackalloc nint[entries.Length];
            for (var i = 0; i < entries.Length; i++)
            {
                keys[i] = entries[i].Key;
                values[i] = entries[i].Value;
            }
            fixed (nint* keyPointer = keys)
            fixed (nint* valuePointer = values)
            {
                return Created(CFDictionaryCreate(0, keyPointer, valuePointer, entries.Length,
                    Constants.DictionaryKeyCallBacks, Constants.DictionaryValueCallBacks));
            }
        }

        internal void Release()
        {
            foreach (var cf in _objects) { CFRelease(cf); }
            _objects.Clear();
        }

        private nint Created(nint cf)
        {
            if (cf == 0) { throw new CliAuthException(AuthErrorCode.StorageUnavailable); }
            _objects.Add(cf);
            return cf;
        }
    }

    // Exported framework constants, read on first use; the type initializer makes that once and thread-safe. They follow
    // the Get rule and are never released. A missing framework or export fails the keychain call (StorageUnavailable).
    private static class Constants
    {
        private static readonly nint Security = NativeLibrary.Load(SecurityPath);
        private static readonly nint CoreFoundation = NativeLibrary.Load(CoreFoundationPath);

        internal static readonly nint Class = Read(Security, "kSecClass");
        internal static readonly nint ClassGenericPassword = Read(Security, "kSecClassGenericPassword");
        internal static readonly nint AttrService = Read(Security, "kSecAttrService");
        internal static readonly nint AttrAccount = Read(Security, "kSecAttrAccount");
        internal static readonly nint AttrLabel = Read(Security, "kSecAttrLabel");
        internal static readonly nint ValueData = Read(Security, "kSecValueData");
        internal static readonly nint ReturnData = Read(Security, "kSecReturnData");
        internal static readonly nint MatchLimit = Read(Security, "kSecMatchLimit");
        internal static readonly nint MatchLimitOne = Read(Security, "kSecMatchLimitOne");
        internal static readonly nint BooleanTrue = Read(CoreFoundation, "kCFBooleanTrue");

        // The callback structures themselves: their addresses are what CFDictionaryCreate takes.
        internal static readonly nint DictionaryKeyCallBacks = NativeLibrary.GetExport(CoreFoundation, "kCFTypeDictionaryKeyCallBacks");
        internal static readonly nint DictionaryValueCallBacks = NativeLibrary.GetExport(CoreFoundation, "kCFTypeDictionaryValueCallBacks");

        // Each export is a variable holding a CF object reference.
        private static nint Read(nint library, string name)
        {
            var value = *(nint*)NativeLibrary.GetExport(library, name);
            return value != 0 ? value : throw new CliAuthException(AuthErrorCode.StorageUnavailable);
        }
    }

    [LibraryImport(CoreFoundationPath)]
    private static partial void CFRelease(nint cf);

    [LibraryImport(CoreFoundationPath)]
    private static partial nuint CFGetTypeID(nint cf);

    [LibraryImport(CoreFoundationPath)]
    private static partial nuint CFDataGetTypeID();

    [LibraryImport(CoreFoundationPath)]
    private static partial nint CFDataCreate(nint allocator, byte* bytes, nint length);

    [LibraryImport(CoreFoundationPath)]
    private static partial byte* CFDataGetBytePtr(nint data);

    [LibraryImport(CoreFoundationPath)]
    private static partial nint CFDataGetLength(nint data);

    [LibraryImport(CoreFoundationPath)]
    private static partial nint CFStringCreateWithBytes(nint allocator, byte* bytes, nint length, uint encoding,
        byte isExternalRepresentation);

    [LibraryImport(CoreFoundationPath)]
    private static partial nint CFDictionaryCreate(nint allocator, nint* keys, nint* values, nint count,
        nint keyCallBacks, nint valueCallBacks);

    [LibraryImport(SecurityPath)]
    private static partial int SecItemCopyMatching(nint query, nint* result);

    [LibraryImport(SecurityPath)]
    private static partial int SecItemAdd(nint attributes, nint* result);

    [LibraryImport(SecurityPath)]
    private static partial int SecItemUpdate(nint query, nint attributesToUpdate);

    [LibraryImport(SecurityPath)]
    private static partial int SecItemDelete(nint query);

    // Deprecated in the SDK headers but still the way to inspect the legacy default keychain without prompting; declared
    // here directly, so no obsolete warning applies.
    [LibraryImport(SecurityPath)]
    private static partial int SecKeychainCopyDefault(nint* keychain);

    [LibraryImport(SecurityPath)]
    private static partial int SecKeychainGetStatus(nint keychain, uint* status);
}
