# ua-kep

Підписання та перевірка українських електронних документів (КЕП) на Rust. Стандартна
збірка написана на Rust і не потребує OpenSSL, SDK виробника чи доступу до мережі.

[English](https://github.com/dimm-com-ua/ua-kep/blob/main/README.md) ·
[Посібник (англ.)](https://github.com/dimm-com-ua/ua-kep/blob/main/docs/guide.md) ·
[Приклади](https://github.com/dimm-com-ua/ua-kep/tree/main/examples) ·
[Зміни](https://github.com/dimm-com-ua/ua-kep/blob/main/CHANGELOG.md)

| | Підтримується |
| --- | --- |
| Підписи | ДСТУ 4145 з ГОСТ 34.311 або «Купиною», ECDSA P-256/384/521, RSA |
| Формати | CMS / CAdES (`.p7s`), ASiC-E, ASiC-S, PDF (PAdES), XML (XAdES) |
| Довгострокові докази | Позначки часу, OCSP, CRL. Рівні T і LT для PDF, LT, X-L і LTA для CAdES та ASiC-E |
| Ключі | Key-6.dat, PFX / P12, PKCS#8, токени PKCS#11, віддалені сервіси CSC v1 |
| Сервіси | Відповіді Дія.Підпису та Дія.Шерінгу, конверти BankID, пошук сертифіката за ключем |

## Встановлення

```toml
[dependencies]
ua-kep = "1"
```

Потрібен Rust 1.93 або новіший.

## Підписати

```rust
use ua_kep::{Provider, keys::KeyStore};

fn sign(key: &[u8], password: &str, document: &[u8]) -> ua_kep::Result<Vec<u8>> {
    let keys = KeyStore::open_all(key, Some(password))?;
    let signer = KeyStore::select_signer(&keys, &[], None, |_| true)?;
    signer.sign_detached(document)
}
```

Формат контейнера визначається за вмістом. Якщо сертифіката всередині немає, передайте
свій замість `&[]`.

## Перевірити

```rust
use ua_kep::{VerificationPolicy, VerificationReport, asice::trust::TrustStore};

fn check(file: &[u8], original: Option<&[u8]>, store: &TrustStore) -> bool {
    VerificationReport::auto_with_policy(file, original, VerificationPolicy::Lt(store))
        .is_trusted()
}
```

Формат підпису теж визначається автоматично. `VerificationReport::auto(file, original)`
перевіряє лише цілісність, не потребує сховища довіри й ніколи не називає підписувача довіреним.

## Приклади з практики

| Завдання | Приклад |
| --- | --- |
| Підписати файл ключем Key-6.dat або PFX | [`sign_with_key`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/sign_with_key.rs) |
| Дві сторони підписують один PDF-договір | [`sign_contract`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/sign_contract.rs) |
| Перевірити підписаний файл від контрагента | [`check_incoming`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/check_incoming.rs) |
| Надіслати рахунок і акт одним ASiC-E | [`document_package`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/document_package.rs) |
| Погодити наказ кількома особами | [`approval_chain`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/approval_chain.rs) |
| Підписати PDF для довгострокового зберігання | [`long_term_pdf`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/long_term_pdf.rs) |
| Обробити відповідь Дія.Підпису | [`diia_signing`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/diia_signing.rs) |
| Знайти сертифікат для ключа без сертифіката | [`find_certificate`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/find_certificate.rs) |
| Підписати на апаратному токені | [`hardware_token`](https://github.com/dimm-com-ua/ua-kep/blob/main/examples/hardware_token.rs) |

## Що врахувати перед використанням

- Дійсний підпис доводить, що дані відповідають ключу. Хто підписав і чи можна йому
  довіряти, залежить від кореневих сертифікатів, які ви налаштували. Бібліотека не
  визначає юридичну кваліфікацію підпису.
- Незалежного аудиту безпеки не було. Програмне підписання за ДСТУ не має сертифікації
  щодо атак сторонніми каналами. Де це важливо, використовуйте токен або віддалений підпис.
- Фізичні токени та робочі сервіси CSC, BankID і Дії не перевірялися. Тести використовують
  синтетичні дані, програмний токен і публічні зразки ЦЗО.
- Бібліотека читає визначені профілі, а не всі варіанти ETSI. Непідтримувані дані відхиляються.

Подробиці та спосіб повідомити про вразливість описано в
[нотатках з безпеки](https://github.com/dimm-com-ua/ua-kep/blob/main/SECURITY.md).

## Ліцензія

MIT або Apache-2.0, на ваш вибір.
