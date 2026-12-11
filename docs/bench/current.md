# Текущие замеры производительности

Дата: 2026-12-12. Хост нагруженный, loopback; абсолютные числа — нижняя оценка.

## v2_read

```bash
cargo bench -p pulse-zonefile --bench v2_read
```

| Сценарий | p50 |
|---|---:|
| `rrset_warm_lookup_ref_single_page` | 177 ns |
| `rrset_warm_lookup_ref_wide` | 675 ns |
| `full_lookup_ref_wide` | 1.07 µs |

`allocs/op`: warm=0, wide=0, materialized=2, full_request=0.

## v2_cache

```bash
cargo bench -p pulse-zonefile --bench v2_cache
```

| Сценарий | p50 |
|---|---:|
| `per_request_shared_cache` | 1.36 µs |
| `per_request_no_cache` | 17.5 µs |
| `one_key_warm` | 218 ns |
| `warm_reused_snapshot` | 509 ns |

## fast_paths

```bash
cargo bench -p pulse-server --bench fast_paths
```

| Сценарий | full p50 | fast p50 | fast allocs |
|---|---:|---:|---:|
| DNAME in-zone | 1536 ns | 826 ns | 0 |
| DNAME outside | 1013 ns | 581 ns | 0 |
| CNAME loop | 674 ns | 406 ns | 0 |
| DNAME loop | 1222 ns | 476 ns | 0 |
| wildcard CNAME chain | 2460 ns | 1227 ns | 0 |
| oversized TXT UDP | 2910 ns | 493 ns | 0 |
| oversized TXT TCP | 4340 ns | 1802 ns | 0 |
| DNAME YXDOMAIN | 802 ns | 400 ns | 0 |

## Unified PageCache

Попытка объединить `PageCache` (метаданные узла) и `PageCacheV2` (байты)
упирается в zero-copy lifetime: `NodeRef::value` возвращает `DecodedValue<'_>`
со срезами в страницу. Если `NodeRef` начинает владеть `Arc<[u8]>`, эти срезы
ссылаются на локальный владелец и не могут быть возвращены наружу без
самореференции или копирования payload.

Безопасные варианты:

1. Ввести owned-payload (`Arc<[u8]>` + range) в `DecodedValue`/`ItemValue` и
   провести его через `RrsetRecord`/`RrsetRef` — большой рефакторинг API.
2. Оставить zero-copy и кешировать только метаданные (текущее состояние),
   оптимизируя `PageCacheV2` (per-thread метрики, прямое отображение page→set).
