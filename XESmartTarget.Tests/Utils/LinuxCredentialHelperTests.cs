using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using XESmartTarget.Core.Utils;
using Xunit;
using Assert = Xunit.Assert;

namespace XESmartTarget.Tests.Utils
{
    /// <summary>
    /// Tests for LinuxCredentialHelper encrypted-storage (cred.enc) path.
    /// The encrypted file format is: first 16 bytes = AES IV, remaining bytes = AES-256-CBC
    /// ciphertext (PKCS7) of UTF-8 JSON.  The key is SHA-256 of the trimmed /etc/machine-id.
    /// </summary>
    public class LinuxCredentialHelperTests : IDisposable
    {
        // Mirror the same directory the helper uses at runtime.
        private static readonly string CredDir =
            Path.Combine(AppContext.BaseDirectory, "XECredentials");

        private static readonly string CredEncPath = Path.Combine(CredDir, "cred.enc");
        private static readonly string CredJsonPath = Path.Combine(CredDir, "cred.json");
        private readonly string _configuredBundlePath = Path.Combine(Path.GetTempPath(), $"xesmarttarget-bundle-{Guid.NewGuid():N}.enc");
        private readonly string _configuredKeyPath = Path.Combine(Path.GetTempPath(), $"xesmarttarget-bundle-{Guid.NewGuid():N}.key");
        private const string BundlePathVariable = "XESMARTTARGET_CREDENTIAL_BUNDLE_PATH";
        private const string BundleKeyFileVariable = "XESMARTTARGET_CREDENTIAL_BUNDLE_KEY_FILE";
        private static readonly byte[] CredentialBundleHeader = { 0x43, 0x52, 0x45, 0x44, 0x01 };
        private readonly string? _originalBundlePath = Environment.GetEnvironmentVariable(BundlePathVariable);
        private readonly string? _originalBundleKeyFilePath = Environment.GetEnvironmentVariable(BundleKeyFileVariable);

        public LinuxCredentialHelperTests()
        {
            Directory.CreateDirectory(CredDir);
            // Start each test with a clean slate.
            DeleteIfExists(CredEncPath);
            DeleteIfExists(CredJsonPath);
        }

        public void Dispose()
        {
            DeleteIfExists(CredEncPath);
            DeleteIfExists(CredJsonPath);
            DeleteIfExists(_configuredBundlePath);
            DeleteIfExists(_configuredKeyPath);
            Environment.SetEnvironmentVariable(BundlePathVariable, _originalBundlePath);
            Environment.SetEnvironmentVariable(BundleKeyFileVariable, _originalBundleKeyFilePath);
        }

        // -----------------------------------------------------------------------
        // Helpers
        // -----------------------------------------------------------------------

        private static bool HasMachineId => File.Exists("/etc/machine-id");

        private static byte[] GetMachineKey()
        {
            string machineId = File.ReadAllText("/etc/machine-id").Trim();
            return SHA256.HashData(Encoding.UTF8.GetBytes(machineId));
        }

        private static void WriteEncryptedCreds(object credentials)
        {
            string json = JsonSerializer.Serialize(credentials);
            byte[] plaintext = Encoding.UTF8.GetBytes(json);

            byte[] key = GetMachineKey();

            using var aes = Aes.Create();
            aes.Key = key;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.GenerateIV();

            using var encryptor = aes.CreateEncryptor();
            byte[] ciphertext = encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length);

            using var fs = new FileStream(CredEncPath, FileMode.Create, FileAccess.Write);
            fs.Write(aes.IV, 0, aes.IV.Length);
            fs.Write(ciphertext, 0, ciphertext.Length);
        }

        private void WriteConfiguredEncryptedBundle(object credentials, byte[] key)
        {
            string json = JsonSerializer.Serialize(credentials);
            byte[] plaintext = Encoding.UTF8.GetBytes(json);
            byte[] nonce = RandomNumberGenerator.GetBytes(AesGcm.NonceByteSizes.MaxSize);
            byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];
            byte[] ciphertext = new byte[plaintext.Length];
            using (var aes = new AesGcm(key, tag.Length))
                aes.Encrypt(nonce, plaintext, ciphertext, tag, CredentialBundleHeader);

            byte[] file = CredentialBundleHeader
                .Concat(nonce)
                .Concat(tag)
                .Concat(ciphertext)
                .ToArray();
            File.WriteAllBytes(_configuredBundlePath, file);
            File.WriteAllBytes(_configuredKeyPath, key);
        }

        private void UseConfiguredBundle()
        {
            Environment.SetEnvironmentVariable(BundlePathVariable, _configuredBundlePath);
            Environment.SetEnvironmentVariable(BundleKeyFileVariable, _configuredKeyPath);
        }

        private static void DeleteIfExists(string path)
        {
            if (File.Exists(path)) File.Delete(path);
        }

        // -----------------------------------------------------------------------
        // Tests
        // -----------------------------------------------------------------------

        [Fact]
        public void ReadCredential_EncryptedFile_ReturnsCorrectBasicCredentials()
        {
            if (!HasMachineId) return; // cred.enc is Linux-only; skip gracefully on other platforms

            WriteEncryptedCreds(new[]
            {
                new { Target = "https://example.com/api", UserName = "alice", Password = "s3cr3t", AuthScheme = (string?)null }
            });

            var (username, password, authScheme) = LinuxCredentialHelper.ReadCredential("https://example.com/api");

            Assert.Equal("alice", username);
            Assert.Equal("s3cr3t", password);
            Assert.Equal("Basic", authScheme);   // null AuthScheme should default to "Basic"
        }

        [Fact]
        public void ReadCredential_EncryptedFile_ReturnsApiKeyScheme()
        {
            if (!HasMachineId) return; // cred.enc is Linux-only; skip gracefully on other platforms

            WriteEncryptedCreds(new[]
            {
                new { Target = "https://example.com/api", UserName = "myuser", Password = "apikey123", AuthScheme = "ApiKey" }
            });

            var (username, password, authScheme) = LinuxCredentialHelper.ReadCredential("https://example.com/api");

            Assert.Equal("myuser", username);
            Assert.Equal("apikey123", password);
            Assert.Equal("ApiKey", authScheme);
        }

        [Fact]
        public void ReadCredential_EncryptedFile_TargetMatchingIsCaseInsensitive()
        {
            if (!HasMachineId) return; // cred.enc is Linux-only; skip gracefully on other platforms

            WriteEncryptedCreds(new[]
            {
                new { Target = "HTTPS://EXAMPLE.COM/API", UserName = "bob", Password = "pass", AuthScheme = (string?)null }
            });

            var (username, _, _) = LinuxCredentialHelper.ReadCredential("https://example.com/api");

            Assert.Equal("bob", username);
        }

        [Fact]
        public void ReadCredential_EncryptedFile_UnknownTargetReturnsEmpty()
        {
            if (!HasMachineId) return; // cred.enc is Linux-only; skip gracefully on other platforms

            WriteEncryptedCreds(new[]
            {
                new { Target = "https://example.com/api", UserName = "alice", Password = "s3cr3t", AuthScheme = (string?)null }
            });

            var (username, password, authScheme) = LinuxCredentialHelper.ReadCredential("https://other.com/api");

            Assert.Equal("", username);
            Assert.Equal("", password);
            Assert.Equal("Basic", authScheme);
        }

        [Fact]
        public void ReadCredential_EncryptedFilePreferredOverPlainJson()
        {
            if (!HasMachineId) return; // cred.enc is Linux-only; skip gracefully on other platforms

            // Write a cred.json that would return "wronguser" if read.
            var jsonItems = new[]
            {
                new { Target = "https://example.com/api", UserName = "wronguser", Password = "wrong", AuthScheme = (string?)null }
            };
            File.WriteAllText(CredJsonPath, JsonSerializer.Serialize(jsonItems));

            // Write a cred.enc with the correct user.
            WriteEncryptedCreds(new[]
            {
                new { Target = "https://example.com/api", UserName = "rightuser", Password = "right", AuthScheme = (string?)null }
            });

            var (username, _, _) = LinuxCredentialHelper.ReadCredential("https://example.com/api");

            Assert.Equal("rightuser", username);
        }

        [Fact]
        public void ReadCredential_PlainJsonUsedWhenNoEncryptedFile()
        {
            var jsonItems = new[]
            {
                new { Target = "https://example.com/api", UserName = "jsonuser", Password = "jsonpass", AuthScheme = "Basic" }
            };
            File.WriteAllText(CredJsonPath, JsonSerializer.Serialize(jsonItems));

            var (username, password, authScheme) = LinuxCredentialHelper.ReadCredential("https://example.com/api");

            Assert.Equal("jsonuser", username);
            Assert.Equal("jsonpass", password);
            Assert.Equal("Basic", authScheme);
        }

        [Fact]
        public void ReadCredential_NeitherFileExists_ReturnsEmpty()
        {
            var (username, password, authScheme) = LinuxCredentialHelper.ReadCredential("https://example.com/api");

            Assert.Equal("", username);
            Assert.Equal("", password);
            Assert.Equal("Basic", authScheme);
        }

        [Fact]
        public void ReadCredential_ConfiguredEncryptedBundle_ReturnsCredential()
        {
            byte[] key = RandomNumberGenerator.GetBytes(32);
            try
            {
                WriteConfiguredEncryptedBundle(new[]
                {
                    new { Target = "https://example.com/api", UserName = "alice", Password = "qmk_private", AuthScheme = "ApiKey" }
                }, key);
                UseConfiguredBundle();

                var (username, password, authScheme) = LinuxCredentialHelper.ReadCredential("https://example.com/api");

                Assert.Equal("alice", username);
                Assert.Equal("qmk_private", password);
                Assert.Equal("ApiKey", authScheme);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        [Fact]
        public void ReadCredential_ConfiguredBundleWithWrongKey_Throws()
        {
            byte[] key = RandomNumberGenerator.GetBytes(32);
            byte[] wrongKey = RandomNumberGenerator.GetBytes(32);
            try
            {
                WriteConfiguredEncryptedBundle(new[]
                {
                    new { Target = "https://example.com/api", UserName = "alice", Password = "secret", AuthScheme = "ApiKey" }
                }, key);
                File.WriteAllBytes(_configuredKeyPath, wrongKey);
                UseConfiguredBundle();

                Assert.ThrowsAny<CryptographicException>(() =>
                    LinuxCredentialHelper.ReadCredential("https://example.com/api"));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(wrongKey);
            }
        }

        [Fact]
        public void ReadCredential_ConfiguredBundleWithTamperedPayload_Throws()
        {
            byte[] key = RandomNumberGenerator.GetBytes(32);
            try
            {
                WriteConfiguredEncryptedBundle(new[]
                {
                    new { Target = "https://example.com/api", UserName = "alice", Password = "secret", AuthScheme = "ApiKey" }
                }, key);
                byte[] file = File.ReadAllBytes(_configuredBundlePath);
                file[^1] ^= 0x80;
                File.WriteAllBytes(_configuredBundlePath, file);
                UseConfiguredBundle();

                Assert.ThrowsAny<CryptographicException>(() =>
                    LinuxCredentialHelper.ReadCredential("https://example.com/api"));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
    }
}
