using System.Buffers;
using System.Buffers.Text;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.Storage.Linux.Internal;

/// <summary>The outcome of a libsecret password call.</summary>
internal enum SecretStatus
{
    /// <summary>Stored, cleared, or found.</summary>
    Success,

    /// <summary>No matching secret, and no <c>GError</c>: a lookup returning NULL, or a clear with nothing to remove.</summary>
    NotFound,

    /// <summary>A <c>GError</c> (including cancellation), or a store that did not succeed.</summary>
    Failed
}

/// <summary>The state of the Secret Service's default collection, read without loading secrets or prompting.</summary>
internal enum DefaultCollectionState
{
    /// <summary>The default collection exists and is unlocked.</summary>
    Unlocked,

    /// <summary>The default collection is locked; using it could prompt to unlock.</summary>
    Locked,

    /// <summary>The Secret Service has no default collection (or reported an error looking it up).</summary>
    Missing,

    /// <summary>The Secret Service could not be reached.</summary>
    ServiceUnavailable
}

// The native seam shapes are portable, like the macOS ones: substitutes run on every OS, and only the record's Native
// instance, annotated for Linux, calls libsecret.

/// <summary>
/// Looks up a secret by service and key id; on Success, <paramref name="key"/> is a new array owned by the caller with
/// the decoded secret (see <see cref="SecretText.Decode"/>).
/// </summary>
internal delegate SecretStatus SecretLookup(string service, string keyId, CancellationToken token, out byte[]? key);

/// <summary>Stores a secret in the default collection; <paramref name="key"/> stays owned by the caller.</summary>
internal delegate SecretStatus SecretStore(string service, string keyId, string label, byte[] key, CancellationToken token);

/// <summary>Clears the unlocked secrets matching service and key id.</summary>
internal delegate SecretStatus SecretClear(string service, string keyId, CancellationToken token);

/// <summary>Reads the default collection's state.</summary>
internal delegate DefaultCollectionState DefaultCollectionCheck(CancellationToken token);

/// <summary>
/// The Secret Service operations a protector uses: libsecret, or substitutes in tests. Each blocking operation takes
/// the keyring call's token, which cancels its <c>GCancellable</c>.
/// </summary>
[SupportedOSPlatform("linux")]
internal sealed record SecretServiceOperations(SecretLookup Lookup, SecretStore Store, SecretClear Clear,
    DefaultCollectionCheck DefaultCollection, Func<bool> LibraryPresent, Func<bool> SessionBusPresent)
{
    internal static SecretServiceOperations Native { get; } = new(LibSecret.Lookup, LibSecret.Store, LibSecret.Clear,
        LibSecret.DefaultCollection, LibSecret.LibraryPresent, LibSecret.SessionBusPresent);
}

/// <summary>
/// The secret's text form: the key in Base64. Portable; the native calls encode into and decode from native buffers
/// directly, so no managed copy of the text exists.
/// </summary>
internal static class SecretText
{
    internal static int MaxEncodedLength(int keyLength) => Base64.GetMaxEncodedToUtf8Length(keyLength);

    /// <summary>Writes the Base64 of <paramref name="key"/> (no terminator) and returns its length.</summary>
    internal static int Encode(ReadOnlySpan<byte> key, Span<byte> destination)
    {
        var status = Base64.EncodeToUtf8(key, destination, out _, out var written);
        return status == OperationStatus.Done ? written : throw new CliAuthException(AuthErrorCode.StorageUnavailable);
    }

    /// <summary>
    /// The decoded bytes, as they are, in a new array; a secret that is not Base64 is an empty array, so the store reports
    /// it as StorageCorrupt (present but not a key) rather than as missing.
    /// </summary>
    internal static byte[] Decode(ReadOnlySpan<byte> utf8)
    {
        var buffer = new byte[Base64.GetMaxDecodedFromUtf8Length(utf8.Length)];
        var status = Base64.DecodeFromUtf8(utf8, buffer, out _, out var written);
        if (status != OperationStatus.Done)
        {
            CryptographicOperations.ZeroMemory(buffer);
            return [];
        }
        if (written == buffer.Length) { return buffer; }
        var exact = buffer.AsSpan(0, written).ToArray();
        CryptographicOperations.ZeroMemory(buffer);
        return exact;
    }
}

/// <summary>
/// Secrets in the Secret Service through libsecret's non-variadic <c>v</c> functions (ADR 0011, "Platform key storage"),
/// with a fixed schema, the default collection, and a <c>GCancellable</c> per call. Never unlocks and never loads
/// secrets outside a lookup: callers check the default collection first. Every GLib object, <c>GError</c>, returned
/// secret, and native buffer is released before returning; <c>GError</c> messages are never read.
/// </summary>
[SupportedOSPlatform("linux")]
internal static unsafe partial class LibSecret
{
    internal const string LibSecretName = "libsecret-1.so.0";
    private const string GLibName = "libglib-2.0.so.0";
    private const string GObjectName = "libgobject-2.0.so.0";
    private const string GioName = "libgio-2.0.so.0";

    private const string SessionBusVariable = "DBUS_SESSION_BUS_ADDRESS";
    private const string RuntimeDirectoryVariable = "XDG_RUNTIME_DIR";
    private const int SecretServiceNone = 0; // SECRET_SERVICE_NONE: no session opened, no collections loaded.
    private const int SecretCollectionNone = 0; // SECRET_COLLECTION_NONE: no items loaded.

    // SECRET_COLLECTION_DEFAULT, the alias the store targets and the locked check reads.
    private static ReadOnlySpan<byte> DefaultAlias => "default\0"u8;

    private static readonly Lazy<bool> Loaded = new(() => NativeLibrary.TryLoad(LibSecretName, out _));

    /// <summary>
    /// Whether <c>libsecret-1.so.0</c> loads. The handle is kept for the process (GLib libraries are not unloaded).
    /// </summary>
    internal static bool LibraryPresent() => Loaded.Value;

    /// <summary>
    /// Whether a D-Bus session bus can be found the way GDBus finds it: <c>DBUS_SESSION_BUS_ADDRESS</c> is set, or
    /// <c>$XDG_RUNTIME_DIR/bus</c> exists (the systemd user bus socket GDBus falls back to).
    /// </summary>
    internal static bool SessionBusPresent()
    {
        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable(SessionBusVariable))) { return true; }
        var runtimeDirectory = Environment.GetEnvironmentVariable(RuntimeDirectoryVariable);
        // File.Exists is true for a socket: any entry that is not a directory.
        return !string.IsNullOrEmpty(runtimeDirectory) && Path.IsPathRooted(runtimeDirectory) &&
            File.Exists(Path.Combine(runtimeDirectory, "bus"));
    }

    /// <summary><c>secret_password_lookupv_sync</c>; the returned secret is decoded, then freed (and cleared) by libsecret.</summary>
    internal static SecretStatus Lookup(string service, string keyId, CancellationToken token, out byte[]? key)
    {
        key = null;
        var attributes = Attributes(service, keyId);
        try
        {
            using var cancellable = new Cancellable(token);
            nint error = 0;
            var secret = secret_password_lookupv_sync(Schema.Pointer, attributes, cancellable.Handle, &error);
            if (error != 0)
            {
                if (secret != null) { secret_password_free(secret); }
                g_error_free(error);
                return SecretStatus.Failed;
            }
            if (secret == null) { return SecretStatus.NotFound; }
            try
            {
                key = SecretText.Decode(MemoryMarshal.CreateReadOnlySpanFromNullTerminated(secret));
                return SecretStatus.Success;
            }
            finally
            {
                secret_password_free(secret);
            }
        }
        finally
        {
            g_hash_table_unref(attributes);
        }
    }

    /// <summary>
    /// <c>secret_password_storev_sync</c> into the default collection. The Base64 secret is written straight into a
    /// native buffer, cleared and freed after the call.
    /// </summary>
    internal static SecretStatus Store(string service, string keyId, string label, byte[] key, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(key);
        var capacity = SecretText.MaxEncodedLength(key.Length) + 1;
        var password = (byte*)NativeMemory.AllocZeroed((nuint)capacity);
        byte* nativeLabel = null;
        nint attributes = 0;
        try
        {
            nativeLabel = Utf8(label);
            var length = SecretText.Encode(key, new Span<byte>(password, capacity - 1));
            password[length] = 0;
            attributes = Attributes(service, keyId);
            using var cancellable = new Cancellable(token);
            nint error = 0;
            fixed (byte* alias = DefaultAlias)
            {
                var stored = secret_password_storev_sync(Schema.Pointer, attributes, alias, nativeLabel, password,
                    cancellable.Handle, &error);
                if (error != 0)
                {
                    g_error_free(error);
                    return SecretStatus.Failed;
                }
                return stored != 0 ? SecretStatus.Success : SecretStatus.Failed;
            }
        }
        finally
        {
            NativeMemory.Clear(password, (nuint)capacity);
            NativeMemory.Free(password);
            NativeMemory.Free(nativeLabel);
            if (attributes != 0) { g_hash_table_unref(attributes); }
        }
    }

    /// <summary><c>secret_password_clearv_sync</c>: TRUE is Success; FALSE without a <c>GError</c> is NotFound.</summary>
    internal static SecretStatus Clear(string service, string keyId, CancellationToken token)
    {
        var attributes = Attributes(service, keyId);
        try
        {
            using var cancellable = new Cancellable(token);
            nint error = 0;
            var cleared = secret_password_clearv_sync(Schema.Pointer, attributes, cancellable.Handle, &error);
            if (error != 0)
            {
                g_error_free(error);
                return SecretStatus.Failed;
            }
            return cleared != 0 ? SecretStatus.Success : SecretStatus.NotFound;
        }
        finally
        {
            g_hash_table_unref(attributes);
        }
    }

    /// <summary>
    /// <c>secret_service_get_sync</c> without opening a session or loading collections, then
    /// <c>secret_collection_for_alias_sync("default")</c> without loading items, then
    /// <c>secret_collection_get_locked</c>. Nothing here unlocks or prompts.
    /// </summary>
    internal static DefaultCollectionState DefaultCollection(CancellationToken token)
    {
        using var cancellable = new Cancellable(token);
        nint error = 0;
        var service = secret_service_get_sync(SecretServiceNone, cancellable.Handle, &error);
        if (error != 0 || service == 0)
        {
            if (error != 0) { g_error_free(error); }
            if (service != 0) { g_object_unref(service); }
            return DefaultCollectionState.ServiceUnavailable;
        }
        nint collection = 0;
        try
        {
            fixed (byte* alias = DefaultAlias)
            {
                collection = secret_collection_for_alias_sync(service, alias, SecretCollectionNone, cancellable.Handle,
                    &error);
            }
            if (error != 0)
            {
                g_error_free(error);
                return DefaultCollectionState.Missing;
            }
            if (collection == 0) { return DefaultCollectionState.Missing; }
            return secret_collection_get_locked(collection) != 0
                ? DefaultCollectionState.Locked
                : DefaultCollectionState.Unlocked;
        }
        finally
        {
            if (collection != 0) { g_object_unref(collection); }
            g_object_unref(service);
        }
    }

    /// <summary>The schema's layout as compiled, for the layout test (computed without calling libsecret).</summary>
    internal static (int Size, int FlagsOffset, int AttributesOffset, int AttributeSize, int ReservedOffset,
        int Reserved1Offset) SchemaLayout()
    {
        SecretSchema schema = default;
        var start = (byte*)&schema;
        return (sizeof(SecretSchema), (int)((byte*)&schema.Flags - start), (int)((byte*)&schema.Attributes - start),
            sizeof(SecretSchemaAttribute), (int)((byte*)&schema.Reserved - start),
            (int)((byte*)&schema.Reserved1 - start));
    }

    // A string→string GHashTable that owns g_strdup'd copies of its keys and values (freed by g_free with the table).
    private static nint Attributes(string service, string keyId)
    {
        var table = g_hash_table_new_full(GLib.StrHash, GLib.StrEqual, GLib.Free, GLib.Free);
        if (table == 0) { throw new CliAuthException(AuthErrorCode.StorageUnavailable); }
        try
        {
            g_hash_table_insert(table, Duplicate(Schema.ServiceAttribute), Duplicate(service));
            g_hash_table_insert(table, Duplicate(Schema.KeyIdAttribute), Duplicate(keyId));
            return table;
        }
        catch
        {
            g_hash_table_unref(table);
            throw;
        }
    }

    // A GLib-allocated copy (g_strdup) of a short string, encoded on the stack.
    private static nint Duplicate(string value)
    {
        Span<byte> buffer = stackalloc byte[Encoding.UTF8.GetMaxByteCount(value.Length) + 1];
        var length = Encoding.UTF8.GetBytes(value, buffer);
        buffer[length] = 0;
        fixed (byte* pointer = buffer)
        {
            var copy = g_strdup(pointer);
            return copy != 0 ? copy : throw new CliAuthException(AuthErrorCode.StorageUnavailable);
        }
    }

    // A NUL-terminated UTF-8 copy in native memory; the caller frees it with NativeMemory.Free.
    private static byte* Utf8(string value)
    {
        var length = Encoding.UTF8.GetByteCount(value);
        var pointer = (byte*)NativeMemory.Alloc((nuint)length + 1);
        Encoding.UTF8.GetBytes(value, new Span<byte>(pointer, length));
        pointer[length] = 0;
        return pointer;
    }

    // A GCancellable cancelled by the keyring call's token. Disposed by the thread that made the native call, after it
    // returned: the registration is removed first (waiting for a running callback), then the object is released.
    private readonly ref struct Cancellable : IDisposable
    {
        private readonly CancellationTokenRegistration _registration;

        internal Cancellable(CancellationToken token)
        {
            Handle = g_cancellable_new();
            if (Handle == 0) { throw new CliAuthException(AuthErrorCode.StorageUnavailable); }
            // Runs synchronously when the token is already cancelled, so the call then fails at once.
            _registration = token.Register(static state => g_cancellable_cancel((nint)state!), Handle);
        }

        internal nint Handle { get; }

        public void Dispose()
        {
            _registration.Dispose();
            g_object_unref(Handle);
        }
    }

    // GLib's string hash, equality, and free functions, passed to g_hash_table_new_full by address.
    private static class GLib
    {
        private static readonly nint Library = NativeLibrary.Load(GLibName);

        internal static readonly nint StrHash = NativeLibrary.GetExport(Library, "g_str_hash");
        internal static readonly nint StrEqual = NativeLibrary.GetExport(Library, "g_str_equal");
        internal static readonly nint Free = NativeLibrary.GetExport(Library, "g_free");
    }

    // The fixed schema "dev.bijecta.CliAuth.StoreKey" (flags none; string attributes "service" and "key-id"), built once
    // in native memory and never freed: libsecret keeps a static schema's pointer (reserved == 0 means static), so it
    // must outlive every call, including abandoned ones. The type initializer makes the allocation once and thread-safe.
    private static class Schema
    {
        internal const string Name = "dev.bijecta.CliAuth.StoreKey";
        internal const string ServiceAttribute = "service";
        internal const string KeyIdAttribute = "key-id";

        internal static readonly nint Pointer = Create();

        private static nint Create()
        {
            var schema = (SecretSchema*)NativeMemory.AllocZeroed((nuint)sizeof(SecretSchema));
            schema->Name = (nint)Utf8(Name);
            schema->Flags = 0; // SECRET_SCHEMA_NONE
            schema->Attributes[0] = new SecretSchemaAttribute { Name = (nint)Utf8(ServiceAttribute), Type = 0 };
            schema->Attributes[1] = new SecretSchemaAttribute { Name = (nint)Utf8(KeyIdAttribute), Type = 0 };
            // Attribute 2 onwards stay zeroed: a NULL name ends the list. Type 0 is SECRET_SCHEMA_ATTRIBUTE_STRING.
            return (nint)schema;
        }
    }

    // secret-schema.h. Sequential layout gives C's natural alignment: on LP64 (x64, arm64) 4 bytes of padding follow
    // Flags, each attribute's Type, and Reserved, so the struct is 592 bytes.
    [StructLayout(LayoutKind.Sequential)]
    private struct SecretSchemaAttribute
    {
        public nint Name; // const gchar*
        public int Type; // SecretSchemaAttributeType
    }

    [InlineArray(32)]
    private struct SecretSchemaAttributes
    {
        private SecretSchemaAttribute _element;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecretSchema
    {
        public nint Name; // const gchar*
        public int Flags; // SecretSchemaFlags
        public SecretSchemaAttributes Attributes;
        public int Reserved; // gint
        public nint Reserved1; // gpointer reserved1 .. reserved7
        public nint Reserved2;
        public nint Reserved3;
        public nint Reserved4;
        public nint Reserved5;
        public nint Reserved6;
        public nint Reserved7;
    }

    [LibraryImport(LibSecretName)]
    private static partial byte* secret_password_lookupv_sync(nint schema, nint attributes, nint cancellable,
        nint* error);

    [LibraryImport(LibSecretName)]
    private static partial int secret_password_storev_sync(nint schema, nint attributes, byte* collection, byte* label,
        byte* password, nint cancellable, nint* error);

    [LibraryImport(LibSecretName)]
    private static partial int secret_password_clearv_sync(nint schema, nint attributes, nint cancellable, nint* error);

    // Clears the secret's memory before freeing it.
    [LibraryImport(LibSecretName)]
    private static partial void secret_password_free(byte* password);

    [LibraryImport(LibSecretName)]
    private static partial nint secret_service_get_sync(int flags, nint cancellable, nint* error);

    [LibraryImport(LibSecretName)]
    private static partial nint secret_collection_for_alias_sync(nint service, byte* alias, int flags,
        nint cancellable, nint* error);

    [LibraryImport(LibSecretName)]
    private static partial int secret_collection_get_locked(nint collection);

    [LibraryImport(GLibName)]
    private static partial nint g_hash_table_new_full(nint hashFunc, nint keyEqualFunc, nint keyDestroyFunc,
        nint valueDestroyFunc);

    // Returns gboolean since GLib 2.40 and void before; the result is not needed.
    [LibraryImport(GLibName)]
    private static partial void g_hash_table_insert(nint table, nint key, nint value);

    [LibraryImport(GLibName)]
    private static partial void g_hash_table_unref(nint table);

    [LibraryImport(GLibName)]
    private static partial nint g_strdup(byte* value);

    [LibraryImport(GLibName)]
    private static partial void g_error_free(nint error);

    [LibraryImport(GObjectName)]
    private static partial void g_object_unref(nint instance);

    [LibraryImport(GioName)]
    private static partial nint g_cancellable_new();

    [LibraryImport(GioName)]
    private static partial void g_cancellable_cancel(nint cancellable);
}
