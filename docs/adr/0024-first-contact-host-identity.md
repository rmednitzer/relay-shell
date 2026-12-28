# ADR 0024: `accept-new` judges a host by the name that asyncssh verifies

- Status: Accepted
- Date: 2026-12-24

## Context

With `known_hosts` set to `accept-new`, the default, the relay trusts the key of
a new host and refuses a changed key of a known one. Up to v0.6.0 it decided
which case applies on its own. It resolved the host name and port, looked them
up in `known_hosts` and, without a match, connected with every host-key check
turned off.

asyncssh reads `ssh_config` itself and can arrive at another name or port, for
example through `Include`, a wildcard `Host` block or `HostKeyAlias`. The relay
then took a known host for a new one and accepted a changed key (A24-S2). For an
alias of its own, the relay passed on the resolved host name only, so asyncssh
never saw the `HostKeyAlias` of that `Host` block. For a known host, asyncssh
also trusted every key that `known_hosts` lists for its address, so an old entry
for that address could vouch for a changed key. The separate lookup had two more
gaps. A key that `known_hosts` revokes was accepted when the host had no other
entry. A new host was not recorded when its key was already in the file under
another name, so it stayed new forever (A24-S8).

## Decision

Checks stay on for every `accept-new` connection, and one reading of
`known_hosts` answers both questions.

1. The relay reads `known_hosts` once per connection and passes this snapshot to
   asyncssh. A missing file counts as empty. A file that cannot be read or
   parsed refuses the connection.
2. asyncssh decides which name and port it verifies. When no trusted key
   matches, it asks the relay. The relay accepts the key only if the snapshot
   has no entry for that name and port. This happens in the key exchange, before
   the relay authenticates.
3. While there is no such entry, an entry under the name that the relay connects
   to still counts, for example under the `HostName` of an alias with
   `HostKeyAlias`. v0.6.0 knew and recorded only that name. Without this step the
   first connection after an upgrade would accept any key. The key recorded there
   also counts while the new name is covered only by a certificate authority. A key
   that is revoked under either name is refused. A revocation without a port holds for
   every port. asyncssh ignores it once a key is listed for the port.
4. A line that only revokes a key is not an entry. asyncssh refuses the revoked
   key, and any other key of that host is a first contact.
5. The relay records an accepted key under the name and port that asyncssh
   verified, unless that line exists. It records a `HostKeyAlias` without a port, as
   `ssh` does, so each program reads the entries of the other. A line of `known_hosts`
   cannot name every alias, for example one with a comma or a wildcard. The key is then
   recorded under the name that the relay connects to.
6. The network address does not count, whether the name is new or known. An old
   entry for a reused address neither vouches for a name nor blocks it, as in OpenSSH
   with its default
   [`CheckHostIP no`](https://man.openbsd.org/ssh_config#CheckHostIP).
   Revocations for the address still apply.
7. An alias whose `Host` block sets `HostName` gets its `HostKeyAlias` from the
   relay, because asyncssh matches `ssh_config` against the name it connects to and
   does not see the alias. asyncssh's own reader finds the option, so patterns,
   `Match`, `Include` and quotes mean the same in both places. The reader is limited
   to the keywords that decide this option. The other options of an alias are
   resolved as before.
8. Such an alias never shares a connection with another name. Neither do a call that
   names no port and a call for port 22, because `ssh_config` can set another port
   for the first.
9. A host certificate from an unknown authority is never accepted. On first
   contact the relay connects once more, asks for the plain key and judges that.
   The second attempt gets what the first one left of the connect timeout. OpenSSH
   also falls back to the plain key. The same holds for a certificate that asyncssh
   refuses because the authority signed it with SHA-1 (`ssh-rsa`). The relay does
   not learn who that authority is, so it does not try again if any revocation
   applies to the name.

`strict` still accepts only what `known_hosts` lists, and a missing file refuses every
host. It reads the file in the same way. Steps 3, 7 and 8 apply to it, and an entry
for the address counts only while the name has none. The meaning of `ignore`, the
setting that refuses a weaker mode per call, and the verification of jump hosts do
not change.

## STPA and threat analysis

The operator chooses the mode and maintains `ssh_config` and `known_hosts`.
asyncssh verifies, and the relay answers for keys that asyncssh does not know. A
refusal reaches the caller as an error.

| Loss and hazard | Unsafe action and scenario | Constraint and verification |
|---|---|---|
| L-1, commands or credentials reach the wrong host. H-1, a changed key of a known host is accepted. | UCA-1, accept a key although the host has an entry. CS-1, the relay looks up another name or port than asyncssh verifies, or reads `ssh_config` by other rules. CS-2, `known_hosts` changes between two readings. CS-3, a second alias reuses the connection of the first. CS-7, the only entry is under the name that v0.6.0 used. CS-9, an old entry for the address of a known host vouches for the key. | SC-1, judge the name and port that asyncssh passes, from the snapshot it verified against, take the `HostKeyAlias` from asyncssh's reader, let the older name count until the new one has an entry, leave the address out, and never share a connection between two names or ports. `test_changed_key_is_refused_under_the_name_ssh_config_chooses`, `test_the_entry_ssh_wrote_for_a_host_key_alias_counts`, `test_host_key_alias_is_the_one_asyncssh_would_use`, `test_host_key_alias_depends_on_the_user_of_the_call`, `test_the_dialled_name_counts_until_the_alias_has_an_entry`, `test_an_entry_for_the_address_does_not_decide_about_a_known_name`, `test_a_file_that_cannot_be_read_refuses_the_connection`, `test_damaged_entry_for_the_verified_name_refuses`, `test_two_aliases_of_one_address_are_verified_separately`, `test_an_unset_port_is_not_port_22_for_the_connection_cache` |
| L-1. H-2, a revoked key is accepted. | UCA-2, turn the checks off for a host whose only line revokes a key. CS-4, a host that got a new key shows the old one again. | SC-2, never connect without checks in this mode. `test_a_revocation_alone_does_not_make_a_host_known`, `test_a_revocation_for_the_address_still_refuses_a_new_name`, `test_a_revocation_without_a_port_counts_on_every_port`, `test_refused_ca_algorithm_does_not_get_past_a_revocation` |
| L-1. H-3, a host stays new forever. | UCA-3, leave out the record of an accepted key, or write a line that does not match. CS-5, two hosts share a key and only the first is recorded. CS-12, the alias holds a character that means something else in `known_hosts`. | SC-3, compare name and key, not the key alone, and record only a name that the line can hold. `test_hosts_that_share_a_key_are_each_recorded_and_verified`, `test_an_alias_that_no_line_can_hold_is_recorded_under_the_dialled_name` |
| L-2, the operator cannot reach a host. H-4, a new host or a recorded key is refused. | UCA-4, refuse a first contact. UCA-5, stop too early. CS-6, a reused address has an old entry, a revocation covers all names, or the server shows a certificate from an unknown authority. CS-8, `ssh_config` holds a line for the alias that asyncssh rejects. CS-10, an authority for the alias hides the recorded key. CS-11, a `Match exec` command uses up the connect timeout. | SC-4, decide by name, ignore lines that only revoke, ask for the plain key once, read only the options that count, and leave the time for reading `ssh_config` out of the timeout. `test_an_old_entry_for_the_address_does_not_block_a_new_name`, `test_revoking_for_every_host_still_allows_a_new_one`, `test_certificate_from_an_unknown_ca_records_the_plain_key`, `test_certificate_with_a_refused_ca_algorithm_records_the_plain_key`, `test_an_alias_connects_despite_a_line_that_asyncssh_rejects`, `test_an_authority_for_the_alias_does_not_hide_the_recorded_key`, `test_the_connect_timeout_does_not_cover_commands_in_ssh_config`, `test_strict_still_trusts_an_entry_for_the_address` |

The tests are in `tests/test_ssh_hostkeys.py` and use real asyncssh servers on
loopback.

The first contact itself is still trusted. Someone who controls the network at
that moment can present their own key (STRIDE: spoofing). Two first contacts at
the same time can accept two different keys, and both are then recorded and
trusted. If the relay cannot write `known_hosts`, every connection to a new host
is a first contact. Use `strict` for every host whose identity matters.

## Consequences

- A changed key that v0.6.0 accepted is now refused with `HostKeyNotVerifiable`
  or `KeyExchangeFailed`. Verify the new key through another channel before you
  replace the entry. This includes, also in `strict` mode, a host whose current key
  is listed only for its address while its name has another key.
- Lines that v0.6.0 recorded still count. For an alias with `HostKeyAlias`, an entry
  under that name now decides, as in `ssh`. If it holds an old key, the host is
  refused even if the entry under the `HostName` or the address is current.
- One entry under a `HostKeyAlias` covers every port of the host, as in `ssh`. A call
  with another `port` must then meet the same key.
- A host certificate for an alias with `HostKeyAlias` must name it as a principal, as
  in `ssh`. v0.6.0 compared the `HostName`.
- `ssh_config` is read once more for each new connection to an alias, so a
  `Match exec` command in it runs once more. One in a block that matches only the
  alias itself (`originalhost`) now runs although it did not before. The connect
  timeout bounds neither. A line that asyncssh cannot read and that decides about the
  `HostKeyAlias` refuses the connection. Mode `ignore` does not read the file for this.
- To roll back, revert the change. The lines it wrote stay valid. v0.6.0 does not
  look under a `HostKeyAlias`, so it takes a host recorded only there for a new one.

## Alternatives considered

- **Pass an alias to asyncssh as written, so that all of its options apply.** This
  was built and withdrawn on the same day. asyncssh refuses to connect if a
  matching block names an `IdentityFile` that does not exist or has a value such as
  `ConnectTimeout 10s`. `ssh` accepts both, and today neither affects a call by
  alias. A block that matches only the `HostName` and sets a jump host would stop
  applying, and `ForwardAgent` would take effect without notice. The missing options
  stay open as A24-S4.
- **Find the `HostKeyAlias` with the relay's own small reader.** Also built and
  withdrawn on the same day. It differed from asyncssh on comments, quotes, `none`,
  `Match` and `Include`. Its value replaces the one that asyncssh finds, so it could
  accept a changed key that v0.6.0 refused.
- **Let the address of a known host count, as asyncssh does.** An old entry for a
  reused address would vouch for another host, and one with a port would hide the
  entry under a `HostKeyAlias`.
- **Let only the entry under the `HostKeyAlias` count, as `ssh` does.** After an
  upgrade, `accept-new` would take each such host for a new one, and `strict` would
  refuse it.
- **Resolve `ssh_config` completely in the relay.** A second implementation of
  asyncssh's rules, which would drift again.
- **Read the name and port from asyncssh's options before connecting.** The
  lookup and the verification would still be two steps on two readings of the
  file.
- **Connect without checks and compare the key afterwards.** By then the relay
  has authenticated to the wrong host.

### 2026-12-27 · Preserve the route of an alias (A24-S4)

<span class="rs-unreleased">Not in v0.7.0</span> An exact inventory name still wins. Otherwise `user@name`
selects the same entry as `name`, with the supplied user. Explicit call options
still take precedence. Checking the inline user and retaining the existing
admission tier for an explicit user are independent of inventory resolution.

When the literal alias maps to another name, resolve the six documented
options with asyncssh's reader on a new dial. Use the original name and
requested user and port. Pass the selected options to the connection to the
resolved hostname. This retains settings that apply only to that hostname.
A `ProxyJump none` disables that jump. Relay Shell still selects a single
identity file. The list of aliases remains a static view, with no commands
executed to populate it. The operator owns both files and any includes.

- L-1, H-1. UCA-5 and CS-10, resolving a user and host in the wrong order,
  reusing a connection with a different identity or reading quotes differently
  directs credentials to the wrong service. SC-5 requires preserving the
  configured route, key and verification mode for the whole connection lifetime.
  Separate cache entries by alias even in `ignore` mode. The same inventory
  resolver supplies the audit mode. Verify strict refusal before authentication,
  explicit overrides, tabs, includes, `Match`, and cache isolation.
- L-2, H-4. UCA-6 and CS-11, reinterpreting every keyword in the original alias
  either blocks a valid login or starts an unexpected local helper. SC-6 limits
  the reader to the six options and their selectors. A damaged selected option
  must stop the dial. Exercise the unused timeout directive, unavailable second
  key, and malformed alias with and without verification.

An operator's `Match exec` can run during alias resolution, including in
`ignore` mode. It is trusted local code outside the network timeout. Cache
hits do not run it. Do not rely on a config edit to revoke an existing
connection. Close cached transports and reload the inventory after changes.
The first contact and file replacement races above remain. Rolling back
restores the earlier lookup rules. Inspect any previously learned entries
independently before using a different route.
