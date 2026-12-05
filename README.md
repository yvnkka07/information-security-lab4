# Лабораторна робота 4 — DES
Python 3.10+, Linux / WSL / Git Bash. Навчальний код, не для реального захисту.

```sh
sh run.sh trace 133457799BBCDFF1 0123456789ABCDEF
python3 tests.py
python3 analysis_des.py
printf 'Hello' > input.txt
sh run.sh enc 0123456789ABCDEF input.txt encrypted.bin
TAG=$(sh run.sh mac 133457799BBCDFF1 encrypted.bin)
sh run.sh verify 133457799BBCDFF1 encrypted.bin "$TAG" && sh run.sh dec 0123456789ABCDEF encrypted.bin restored.txt
sha256sum input.txt restored.txt
```
Для прихованого введення ключа замініть KEYHEX на `-`.
Парність: попередження; слабкі ключі відхиляються незалежно від парності.
CBC-MAC з PKCS#7 не є безпечним для повідомлень змінної довжини. DES застарілий.

## Відтворення графіків і тестів
Для графіків встановіть `python3 -m pip install -r requirements.txt` (за потреби у віртуальному середовищі). Основна програма не потребує сторонніх пакетів. `python3 analysis_des.py` автоматично створює обидві PNG-гістограми. `python3 tests.py` перевіряє також приховане введення через псевдотермінал Linux/WSL, парність, слабкі ключі, доповнення та різні IV. Тест 16 IV є вибірковою перевіркою, а не доказом випадковості.

## Перед здачею
Додайте фактичне посилання на GitHub до протоколу. У декларації ШІ вкажіть допомогу з генерацією коду, тестів та тексту звіту; окремо зазначте лише ті перевірки, які справді виконали самостійно. Не використовуйте навчальні ключі для реальних даних.

## Interactive mode

Run without command-line arguments:

Linux:
    sh run.sh

Windows:
    py main.py

The interactive menu supports:
- File encryption (DES-CBC).
- File decryption.
- CBC-MAC generation.
- CBC-MAC verification.
- Hidden hexadecimal key input.
- Interactive input and output file paths.
- Invalid menu selection handling.

All original command-line modes remain available.

The interactive workflow was tested on Windows.
Automated regression tests and interactive startup
were successfully verified on Ubuntu (WSL).
