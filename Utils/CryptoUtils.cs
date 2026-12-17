using System;
using System.Runtime.InteropServices;
using System.ComponentModel;

namespace SharpPrivHound.Utils
{
    public static class CryptoUtils
    {
        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern bool CryptUnprotectData(
            ref DATA_BLOB pDataIn,
            IntPtr ppszDataDescr,
            ref DATA_BLOB pOptionalEntropy,
            IntPtr pvReserved,
            ref CRYPTPROTECT_PROMPTSTRUCT pPromptStruct,
            int dwFlags,
            ref DATA_BLOB pDataOut);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
        private struct DATA_BLOB
        {
            public int cbData;
            public IntPtr pbData;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
        private struct CRYPTPROTECT_PROMPTSTRUCT
        {
            public int cbSize;
            public int dwPromptFlags;
            public IntPtr hwndApp;
            public string szPrompt;
        }

        private const int CRYPTPROTECT_UI_FORBIDDEN = 0x1;

        public static byte[] Unprotect(byte[] encryptedData, byte[] optionalEntropy = null)
        {
            DATA_BLOB dataIn = new DATA_BLOB();
            DATA_BLOB dataOut = new DATA_BLOB();
            DATA_BLOB entropy = new DATA_BLOB();
            CRYPTPROTECT_PROMPTSTRUCT prompt = new CRYPTPROTECT_PROMPTSTRUCT();
            
            prompt.cbSize = Marshal.SizeOf(typeof(CRYPTPROTECT_PROMPTSTRUCT));

            try
            {
                dataIn.pbData = Marshal.AllocHGlobal(encryptedData.Length);
                dataIn.cbData = encryptedData.Length;
                Marshal.Copy(encryptedData, 0, dataIn.pbData, encryptedData.Length);

                if (optionalEntropy != null)
                {
                    entropy.pbData = Marshal.AllocHGlobal(optionalEntropy.Length);
                    entropy.cbData = optionalEntropy.Length;
                    Marshal.Copy(optionalEntropy, 0, entropy.pbData, optionalEntropy.Length);
                }

                if (CryptUnprotectData(ref dataIn, IntPtr.Zero, ref entropy, IntPtr.Zero, ref prompt, CRYPTPROTECT_UI_FORBIDDEN, ref dataOut))
                {
                    byte[] result = new byte[dataOut.cbData];
                    Marshal.Copy(dataOut.pbData, result, 0, dataOut.cbData);
                    return result;
                }
                else
                {
                    int err = Marshal.GetLastWin32Error();
                    throw new Win32Exception(err);
                }
            }
            finally
            {
                if (dataIn.pbData != IntPtr.Zero) Marshal.FreeHGlobal(dataIn.pbData);
                if (entropy.pbData != IntPtr.Zero) Marshal.FreeHGlobal(entropy.pbData);
                if (dataOut.pbData != IntPtr.Zero) Marshal.FreeHGlobal(dataOut.pbData);
            }
        }
    }
}
