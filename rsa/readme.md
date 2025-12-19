# RSA + Number Theory Services

## Соответствие требованиям
1) NumberTheoryService (stateless):
- gcd (Евклид вручную), egcd (Безу), modinv, pow_mod (без pow(a,e,m)),
- символы Лежандра и Якоби.

2) Вероятностные тесты простоты (OO + Template Method):
- Fermat, Solovay–Strassen, Miller–Rabin
- общий интерфейс: is_probable_prime(n, min_prob in [0.5, 1))

3) RSAService (ООП):
- nested enum PrimeTestType
- nested service KeyGen(prime_test_type, min_prob, bits)
- защита ключей от Fermat factoring (p и q не близки)
- защита от Wiener (порог d + самопроверка Wiener attack)

4) WienerAttackService:
- attack(n,e) возвращает d, phi(n), и список конвергентов e/n.

## Запуск
### Генерация ключей
python cli.py gen-keys --bits 2048 --min-prob 0.999999 --prime-test miller_rabin --out private.json --pub public.json

### Шифрование/дешифрование файла (демо)
python cli.py encrypt --pub public.json --in input.bin --out input.bin.rsa --threads 8
python cli.py decrypt --priv private.json --in input.bin.rsa --out output.bin --threads 8

### Wiener check
python cli.py wiener --n <decimal or 0x...> --e 65537

### Тесты
python tests.py
