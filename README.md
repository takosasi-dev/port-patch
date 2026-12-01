# サーバ点検(PortPatch)

AlmaLinux 9 のサーバで、**溜まっている更新**と、**待ち受けているポートと防壁(firewalld)の食い違い**を、ターミナルの 1 つの画面で見る道具です。必要なら、確認画面を挟んで直せます。

`dnf check-update`・`dnf needs-restarting`・`ss -tulpn`・`firewall-cmd --list-all` を別々に打って頭の中で突き合わせる代わりに使います。

## 開発状況(先に読んでください)

**開発中で、実機ではまだ確かめていません。**

- dnf・ss・firewall-cmd の出力の読み取りは、一般的な出力の形をもとに書いています。テストに使っている fixture(`tests/fixtures/synthetic/`)は手で作った見本で、実際のサーバの出力ではありません。
- 確かめてあるのは、この見本に対する自動テストと、疑似端末の中で画面が落ちずに動くことだけです。
- 初めて使うサーバでは、まず `portpatch --no-sudo --dump` で読み取りが合っているかを、手で打ったコマンドの結果と見比べてください。「読めなかった行」が出たら、その行は判定に入っていません。

## 何をするか

**更新タブ**

- 更新があるパッケージの一覧(新しい版、リポジトリ、種別、重要度)。重要度の高い順に並びます
- セキュリティ修正の件数と重要度ごとの件数、キャッシュの古さ
- 再起動が要るか、再起動が要るサービス

**ポートタブ**

待ち受けの 1 つずつに、次のどれかを付けます。

| 判定 | 意味 |
| --- | --- |
| この機械の中だけ | 127.0.0.0/8 か ::1 で待ち受けている |
| 外から届く可能性あり | firewalld の動いているゾーンのどれかで許可されている |
| 防壁で閉じている | どのゾーンでも許可されていない |
| 開けているのに使っていない | firewalld で許可しているのに、当たる待ち受けが無い |
| 防壁が動いていない | firewalld が止まっているか、状態を読めない |

`*` は、ランタイムと永続の設定で違う項目です。

**変更操作(どれも確認画面を挟みます)**

| キー | 操作 | 実行するコマンド |
| --- | --- | --- |
| `m` | キャッシュの更新 | `sudo dnf makecache` |
| `u` | 更新の適用(セキュリティだけ / 全部) | `sudo dnf upgrade --security` / `sudo dnf upgrade` |
| `R` | サービスの再起動 | `sudo systemctl restart <unit>` |
| `c` | firewalld の許可を閉じる | `sudo firewall-cmd --zone=<z> --remove-port=...` か `--remove-service=...`(ランタイムと永続の 2 本) |
| `o` | firewalld のポートを開ける | `sudo firewall-cmd --zone=<z> --add-port=...`(同上) |

確認画面には、実行するコマンドの全文、何が変わるか、元に戻すコマンドが出ます。`y` で実行、それ以外のキーで取り消しです。

## しないこと

- サーバの再起動・停止(必要なときはコマンドを表示するだけ)
- SSH を塞ぐ操作(`ssh` サービス、22/tcp、sshd が待ち受けているポートは閉じられません。待ち受けを読み切れなかったときも閉じません)
- `sshd`・`dbus`・`systemd-*`・`NetworkManager`・`firewalld`・`polkit` の再起動
- firewalld のゾーン・ターゲット・リッチルールの変更、`--reload`
- 更新の自動適用や予約、パッケージの個別のインストール・削除
- 下の一覧に無いコマンドの実行。コマンドは argv の配列で渡し、シェルは通しません

実行するコマンドは `dnf`・`ss`・`firewall-cmd`・`systemctl restart`・`uname -r`・`rpm -q kernel`・`sudo -v` だけです(一覧は `portpatch/runner.py` の `COMMANDS`)。

## 動作環境

- AlmaLinux 9(RHEL 9 系。Rocky Linux 9・RHEL 9 でも起動します)。ほかの OS では起動時に止まります
- Python 3.11 以上。依存はありません(標準ライブラリだけ)
- 端末は 80x24 以上

## 入れ方

```sh
python3.11 -m pip install --user git+https://github.com/takosasi-dev/port-patch
```

`~/.local/bin/portpatch` が入ります。

## 使い方

```sh
portpatch                 # sudo のパスワードを 1 回入れてから画面を出す
portpatch --no-sudo       # 読むだけモード(変更操作はできない)
portpatch --dump          # 画面を出さず、解析結果をテキストで出す
portpatch --fixtures DIR  # コマンドを実行せず、DIR/<キー>.txt を出力として読む
portpatch --version
```

- **一般ユーザーで起動します**(`sudo portpatch` ではありません)。起動時に `sudo -v` が端末から直接パスワードを読み、以後は `sudo -n` で実行します。パスワードを PortPatch が受け取ることはありません。
- パスワードの入力を Ctrl-C で抜けると、読むだけモードで起動します。読むだけモードでは、待ち受けのプロセス名が「不明(権限不足)」になることがあります。
- `dnf upgrade` は画面を一時的に抜けて、dnf の出力をそのまま端末に流します。`-y` は付けないので、dnf の「Is this ok」でもう一度判断できます。tmux の外では、`y` ではなく `yes` の入力を求めます(SSH が切れると更新が途中で止まるため)。

キー:

| キー | 動き |
| --- | --- |
| `1` `2` Tab | タブの切り替え |
| `j` `k` ↓ ↑ | 行の移動 |
| Enter | 詳細(Esc か `h` で戻る) |
| `r` | 読み直し |
| `s` | (更新タブ)セキュリティ修正だけに絞る |
| `q` | 終了 |

## 設定と記録

設定ファイルは無くても動きます。`~/.config/portpatch/config.toml`:

```toml
# 「開けているのに使っていない」から外すサービス
ignore_unused = ["dhcpv6-client"]
# dnf を読むコマンドのタイムアウト(秒)
dnf_timeout_sec = 60
```

実行した操作と起動は `~/.local/state/portpatch/actions.jsonl` に 1 行 1 件で残ります。書くのは argv・終了コード・所要時間だけで、コマンドの出力は書きません。1MB を超えると `actions.jsonl.1` に回します。

## 分かっている制限

- 「今の版」の列は `-` です。入っている版を取るコマンドを、実行してよいコマンドの一覧に入れていないためです。
- 更新の一覧は `dnf -C`(キャッシュだけ)で読みます。キャッシュが古いと一覧も古いので、`m` で更新してください。
- 待ち受けの判定は、動いている全ゾーンの許可の「和」です。NIC ごとのゾーンの違いは見ません(届く可能性を多めに出す側に倒しています)。
- リッチルール、nftables・iptables の直接の設定、SELinux、サーバの外側(ルーターや VPN)の設定は見ません。firewalld で開けても、外から届くとは限りません。
- ソケット起動の sshd(待ち受けのプロセスが systemd になる構成)は、SSH の待ち受けとして見分けられません。その構成では `c` を使わないでください。

## 開発

```sh
python tests/run_all.py     # 解析・判定・禁止の判定・記録のテスト(Windows でも動く)
python tests/smoke_tui.py   # Linux だけ。疑似端末の中で画面を動かす
python -m portpatch --fixtures tests/fixtures/synthetic --dump
```

## ライセンス

MIT
