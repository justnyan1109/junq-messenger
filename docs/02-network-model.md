# 02 — Network model

## Узлы

```text
node_id = hash(public keys)
```

Узел может совмещать роли:

- client;
- federation server;
- relay;
- storage;
- beacon committee member.

Роль — это capability в подписанном descriptor, а не отдельный тип адреса.

## Карта

Каждый клиент поддерживает карту:

```text
node_id
  overlay address (IPv6 / jnet:<hex>)
  coords (root→node)
  parent
  root
  latency
  last_seen
  capabilities
  federation descriptor
```

Источники:

- jnet peers и key directory;
- route lookup/path notifications;
- federation gossip;
- beacon committee list.

Карта нужна для:

- выбора relay;
- выбора федерации;
- диагностики;
- onion-маршрута;
- отображения в UI.

## Адресация

- `node_id` — основной адрес;
- overlay IPv6 — удобный человекочитаемый адрес;
- `junq` не обязан использовать IPv6;
- federation descriptor может содержать `jnet:<hex>` или другой endpoint.

## Onion-маршрут

```text
client -> relay1 -> relay2 -> relay3 -> destination
```

- relay1 знает client (по jnet-сессии) и relay2;
- relay2 знает relay1 и relay3;
- relay3 знает relay2 и destination/federation;
- никто не знает всю цепочку одновременно.

## Федерация

Федерация — это узел с:

- storage;
- relay;
- beacon;
- descriptor;
- квотами;
- политикой allow/deny.

Клиент может использовать несколько федераций и реплицировать blob'ы.

## Offline

Если получатель офлайн:

1. отправитель строит onion до федерации;
2. кладёт blob в storage;
3. получатель периодически делает fetch;
4. получатель расшифровывает и подтверждает получение.

## Сеть vs приложение

jnet отвечает за:

- identity;
- link/session;
- route;
- map;
- multi-hop.

`junq` отвечает за:

- federation descriptors;
- envelopes;
- blind storage;
- onion layers;
- beacon/PoW;
- UX.

TUN/SOCKS — не часть `junq`.
