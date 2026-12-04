# TODO

Créer les namespace via le rust, un thread par IP/machine qui gère les transferts, comme ça pas besoin de sync

Drop les namespace à la fin

Voir pour la fragmentation des packets, potentiellement flag fragment more à côté du taint. Peut être ok de mettre gros mtu temporairement dans les namespaces.

Pour par avoir 2 ports ethernet, fait un setup ns pour les simuler en dehors de Fos-R.

En théorie, on pourrait avoir n ports ethernet, et m subnet.
On voit pas quand les comms sont intra subnet.

On vire le fosr-router pour le mettre à l'extérieur en enlevant le --capture.

Dans l'état actuel, les thread sont pas synchro on fait comme si c'était des machines différentes je crois.

# Eval

- 17 décembre petite soutenance, slides
    - Contexte
    - Enjeux
    - Pas que du technique, mais faut un peu
    - Focus et là techniquement, pourquoi pas, mais pas que, faut aussi parler features.
    - Rester haut niveau.
    - Technique plutôt archi, pas trop implé.
    - 2 gros modules, inject across sur ma machine, mais secondaire c'est avoir plusieurs machines avec les problèmes de synchro avec eBPF.
- 12 février démo
- soutenance final : 15 avril + démo

# Infos

Pour lancer avec --netns, il faut sudo donc lancer cargo run en privilégié. Cela se fait avec par exemple:

```sh
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" cargo run --release -p fosr-cli --features net_injection -- inject-across -m ccd -n crates/fosr-lib/default_topologies/lab-across.yaml -s 42 -d 2min -o out.pcap --netns --capture router.pcap
```

Ou en créant un alias:

```sh
alias cargo-root='CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" cargo'
cargo-root run --release -p fosr-cli --features net_injection -- …
```
