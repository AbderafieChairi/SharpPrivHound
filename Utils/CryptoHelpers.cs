using System;
using System.Security.Cryptography;
using System.Text;

namespace SharpPrivHound.Utils
{
    public static class CryptoHelpers
    {
        public static string DecryptGPPPassword(string cpassword)
        {
            try
            {
                int pad = 4 - (cpassword.Length % 4);
                if (pad < 4) cpassword += new string('=', pad);

                byte[] bytes = Convert.FromBase64String(cpassword);
                byte[] aesKey = new byte[] {
                    0x4e, 0x99, 0x06, 0xe8, 0xfc, 0xb6, 0x6c, 0xc9, 0xfa, 0xf4, 0x93, 0x10, 0x62, 0x0f, 0xfe, 0xe8,
                    0xf4, 0x96, 0xe8, 0x06, 0xcc, 0x05, 0x79, 0x90, 0x20, 0x9b, 0x09, 0xa4, 0x33, 0xb6, 0x6c, 0x1b
                };
                byte[] aesIV = new byte[16];

                using (Aes aes = Aes.Create())
                {
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                    aes.KeySize = 256;
                    aes.BlockSize = 128;
                    aes.Key = aesKey;
                    aes.IV = aesIV;

                    using (ICryptoTransform decryptor = aes.CreateDecryptor())
                    {
                        byte[] decrypted = decryptor.TransformFinalBlock(bytes, 0, bytes.Length);
                        return Encoding.Unicode.GetString(decrypted);
                    }
                }
            }
            catch
            {
                Logger.Status("Failed to decrypt GPP cpassword", "warn");
                return null;
            }
        }
    }
}
