using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace Lab2_Cryptography
{
    class Program
    {
        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("╔══════════════════════════════════════════════════════════════╗");
            Console.WriteLine("║     Лабораторная работа №2: Шифры Цезаря и Виженера          ║");
            Console.WriteLine("╚══════════════════════════════════════════════════════════════╝");
            Console.ResetColor();
            Console.WriteLine();

            // === ВАРИАНТ (на основе кода зачётной книжки) ===
            string D = "2245221245103108"; // Укажите свой код зачётной книжки
            int LAST2 = GetLastDigits(D, 2);
            string LAST4_str = GetLastDigitsString(D, 4);
            int LAST4 = int.Parse(LAST4_str);
            int SUM = D.Sum(c => char.IsDigit(c) ? c - '0' : 0);
            int SEED = LAST4;

            int SHIFT = (LAST2 % 25) + 1;
            int KEYLEN = 4 + (SUM % 3);
            string KEY = BuildKeyFromLast4(LAST4_str, KEYLEN);
            int LEN = 60 + (LAST2 % 21);
            string PREFIX = $"LAB2-{LAST2} ";

            // Вывод параметров
            PrintParameters(D, LAST2, LAST4_str, SUM, SEED, SHIFT, KEYLEN, KEY, LEN, PREFIX);

            // === Генерация открытого текста ===
            string P = GeneratePlainText(PREFIX, LEN, SEED);
            Console.WriteLine($"Исходный текст P (длина {P.Length} символов):");
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine(P);
            Console.ResetColor();
            Console.WriteLine();

            // === Часть 1: шифрование ===
            string C_caesar = CaesarEncrypt(P, SHIFT);
            string C_vig = VigenereEncrypt(P, KEY);

            Console.WriteLine("═══════════════════════════════════════════════════════════════");
            Console.WriteLine("Часть 1: Результаты шифрования");
            Console.WriteLine("═══════════════════════════════════════════════════════════════");
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine($"C_caesar (сдвиг {SHIFT}):");
            Console.WriteLine(C_caesar);
            Console.WriteLine();
            Console.WriteLine($"C_vig (ключ '{KEY}'):");
            Console.WriteLine(C_vig);
            Console.ResetColor();
            Console.WriteLine();

            // Проверка расшифрования
            string P_caesar_dec = CaesarDecrypt(C_caesar, SHIFT);
            string P_vig_dec = VigenereDecrypt(C_vig, KEY);

            Console.WriteLine("Проверка корректности расшифрования:");
            Console.WriteLine($"Цезарь: {(P_caesar_dec == P ? "✓ OK" : "✗ FAIL")}");
            Console.WriteLine($"Виженер: {(P_vig_dec == P ? "✓ OK" : "✗ FAIL")}");
            Console.WriteLine();

            // === Часть 2: known-plaintext атака на Цезаря ===
            Console.WriteLine("═══════════════════════════════════════════════════════════════");
            Console.WriteLine("Часть 2: Known-plaintext атака на шифр Цезаря");
            Console.WriteLine("═══════════════════════════════════════════════════════════════");

            int recoveredShift = RecoverCaesarShift(PREFIX, C_caesar);
            string recoveredP = CaesarDecrypt(C_caesar, recoveredShift);

            Console.WriteLine($"Известный префикс: \"{PREFIX}\"");
            Console.WriteLine($"Первый символ префикса: 'L' (индекс 11)");
            Console.WriteLine($"Первый символ шифротекста: '{C_caesar[0]}' (индекс {char.ToUpper(C_caesar[0]) - 'A'})");
            Console.WriteLine($"Вычисленный SHIFT = ({char.ToUpper(C_caesar[0]) - 'A'} - 11) mod 26 = {recoveredShift}");
            Console.WriteLine($"Проверка на префиксе: {CaesarDecrypt(C_caesar.Substring(0, PREFIX.Length), recoveredShift)}");
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"Восстановленный исходный текст P:");
            Console.WriteLine(recoveredP);
            Console.ResetColor();
            Console.WriteLine();

            // === Часть 3: известный префикс для Виженера ===
            Console.WriteLine("═══════════════════════════════════════════════════════════════");
            Console.WriteLine("Часть 3: Известный префикс раскрывает ключ Виженера");
            Console.WriteLine("═══════════════════════════════════════════════════════════════");

            string recoveredKeyPrefix = RecoverVigenereKeyPrefix(PREFIX, C_vig);
            Console.WriteLine($"Известный префикс: \"{PREFIX}\"");
            Console.WriteLine($"Буквы в префиксе: L, A, B (цифры и дефис игнорируются)");
            Console.WriteLine($"Первые буквы ключа (из атаки): {recoveredKeyPrefix}");
            Console.WriteLine($"Реальный ключ: {KEY}");
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("Вывод: При известном префиксе мы можем немедленно восстановить");
            Console.WriteLine("первые буквы ключа Виженера, так как сдвиг вычисляется как");
            Console.WriteLine("разница между шифротекстом и открытым текстом.");
            Console.ResetColor();
            Console.WriteLine();

            // === brute force для Цезаря ===
            Console.WriteLine("═══════════════════════════════════════════════════════════════");
            Console.WriteLine("Brute force атака на шифр Цезаря");
            Console.WriteLine("═══════════════════════════════════════════════════════════════");
            BruteForceCaesar(C_caesar, PREFIX);

          

            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("═══════════════════════════════════════════════════════════════");
            Console.WriteLine("Программа завершена. Нажмите любую клавишу для выхода...");
            Console.ResetColor();
            Console.ReadKey();
        }

        #region Вспомогательные функции

        static int GetLastDigits(string number, int count)
        {
            string digits = new string(number.Where(char.IsDigit).ToArray());
            if (digits.Length < count)
                return int.Parse(digits.PadLeft(count, '0'));
            return int.Parse(digits.Substring(digits.Length - count));
        }

        static string GetLastDigitsString(string number, int count)
        {
            string digits = new string(number.Where(char.IsDigit).ToArray());
            if (digits.Length < count)
                return digits.PadLeft(count, '0');
            return digits.Substring(digits.Length - count);
        }

        static string BuildKeyFromLast4(string last4, int keylen)
        {
            string digitsToLetters = "";
            foreach (char ch in last4)
            {
                int digit = ch - '0';
                digitsToLetters += (char)('A' + digit);
            }
            StringBuilder key = new StringBuilder();
            for (int i = 0; i < keylen; i++)
                key.Append(digitsToLetters[i % digitsToLetters.Length]);
            return key.ToString();
        }

        static string GeneratePlainText(string prefix, int len, int seed)
        {
            Random rnd = new Random(seed);
            StringBuilder sb = new StringBuilder();
            sb.Append(prefix);

            string letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ ";
            while (sb.Length < len)
            {
                sb.Append(letters[rnd.Next(letters.Length)]);
            }
            return sb.ToString().Substring(0, len);
        }

        static string CaesarEncrypt(string text, int shift)
        {
            shift %= 26;
            char[] result = new char[text.Length];
            for (int i = 0; i < text.Length; i++)
            {
                char c = char.ToUpper(text[i]);
                if (c >= 'A' && c <= 'Z')
                {
                    int idx = (c - 'A' + shift) % 26;
                    result[i] = (char)('A' + idx);
                }
                else
                {
                    result[i] = c;
                }
            }
            return new string(result);
        }

        static string CaesarDecrypt(string cipher, int shift)
        {
            return CaesarEncrypt(cipher, 26 - (shift % 26));
        }

        static string VigenereEncrypt(string text, string key)
        {
            key = key.ToUpper();
            char[] result = new char[text.Length];
            int keyIdx = 0;
            for (int i = 0; i < text.Length; i++)
            {
                char c = char.ToUpper(text[i]);
                if (c >= 'A' && c <= 'Z')
                {
                    int shift = key[keyIdx % key.Length] - 'A';
                    int idx = (c - 'A' + shift) % 26;
                    result[i] = (char)('A' + idx);
                    keyIdx++;
                }
                else
                {
                    result[i] = c;
                }
            }
            return new string(result);
        }

        static string VigenereDecrypt(string cipher, string key)
        {
            key = key.ToUpper();
            char[] result = new char[cipher.Length];
            int keyIdx = 0;
            for (int i = 0; i < cipher.Length; i++)
            {
                char c = char.ToUpper(cipher[i]);
                if (c >= 'A' && c <= 'Z')
                {
                    int shift = key[keyIdx % key.Length] - 'A';
                    int idx = (c - 'A' - shift + 26) % 26;
                    result[i] = (char)('A' + idx);
                    keyIdx++;
                }
                else
                {
                    result[i] = c;
                }
            }
            return new string(result);
        }

        static int RecoverCaesarShift(string prefix, string cipher)
        {
            char plainFirst = char.ToUpper(prefix[0]);
            char cipherFirst = char.ToUpper(cipher[0]);
            int shift = (cipherFirst - plainFirst + 26) % 26;
            return shift;
        }

        static string RecoverVigenereKeyPrefix(string prefix, string cipher)
        {
            StringBuilder keyLetters = new StringBuilder();
            int keyIdx = 0;
            for (int i = 0; i < prefix.Length; i++)
            {
                char p = char.ToUpper(prefix[i]);
                char c = char.ToUpper(cipher[i]);
                if (p >= 'A' && p <= 'Z')
                {
                    int shift = (c - p + 26) % 26;
                    keyLetters.Append((char)('A' + shift));
                    keyIdx++;
                }
            }
            return keyLetters.ToString();
        }

        static void BruteForceCaesar(string cipher, string expectedPrefix)
        {
            Console.WriteLine("Перебор всех 25 возможных сдвигов:");
            Console.WriteLine("┌──────┬────────────────────────────────────────────────────────┐");
            Console.WriteLine("│ Shift│ Расшифрованный текст (начало)                         │");
            Console.WriteLine("├──────┼────────────────────────────────────────────────────────┤");

            int found = 0;
            for (int k = 1; k <= 25; k++)
            {
                string decrypted = CaesarDecrypt(cipher, k);
                string preview = decrypted.Length > 60 ? decrypted.Substring(0, 60) + "..." : decrypted;

                // Критерии осмысленности: начинается с PREFIX или содержит много пробелов
                bool looksMeaningful = decrypted.StartsWith(expectedPrefix) ||
                                      decrypted.Count(ch => ch == ' ') > 5;

                if (looksMeaningful && found < 5)
                {
                    Console.ForegroundColor = ConsoleColor.Green;
                    Console.WriteLine($"│ {k,4} │ {preview,-70} │");
                    Console.ResetColor();
                    found++;
                }
                else if (k == 1 || k == 25 || k % 5 == 0)
                {
                    Console.WriteLine($"│ {k,4} │ {preview,-70} │");
                }
            }
            Console.WriteLine("└──────┴────────────────────────────────────────────────────────┘");
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("Сравнение методов атаки:");
            Console.WriteLine("- Brute force: эффективен из-за малого ключевого пространства (всего 25 ключей)");
            Console.WriteLine("- Known-plaintext: ещё эффективнее, требует всего 1 известный символ");
            Console.ResetColor();
        }

        static void PrintParameters(string D, int LAST2, string LAST4_str, int SUM, int SEED,
                                     int SHIFT, int KEYLEN, string KEY, int LEN, string PREFIX)
        {
            Console.ForegroundColor = ConsoleColor.Magenta;
            Console.WriteLine("═══════════════════════════════════════════════════════════════");
            Console.WriteLine("Параметры варианта (на основе кода зачётной книжки)");
            Console.WriteLine("═══════════════════════════════════════════════════════════════");
            Console.ResetColor();
            Console.WriteLine($"Код зачётной книжки (D):     {D}");
            Console.WriteLine($"LAST2 (последние 2 цифры):    {LAST2}");
            Console.WriteLine($"LAST4 (последние 4 цифры):    {LAST4_str}");
            Console.WriteLine($"SUM (сумма всех цифр):        {SUM}");
            Console.WriteLine($"SEED (число LAST4):           {SEED}");
            Console.WriteLine();
            Console.WriteLine($"SHIFT (сдвиг Цезаря):         {SHIFT} ({(LAST2 % 25) + 1} = {LAST2} mod 25 + 1)");
            Console.WriteLine($"KEYLEN (длина ключа):         {KEYLEN} (4 + {SUM} mod 3)");
            Console.WriteLine($"KEY (ключ Виженера):          \"{KEY}\"");
            Console.WriteLine($"LEN (длина сообщения):        {LEN} (60 + {LAST2} mod 21)");
            Console.WriteLine($"PREFIX (префикс):             \"{PREFIX}\"");
            Console.WriteLine();
        }

       
        #endregion
    }
}