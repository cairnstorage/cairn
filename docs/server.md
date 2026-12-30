# The server: users, folders and the web interface

How a Cairn server's users, tokens and folders are set up and shared, and what its web interface and public links
need. Read it when a server is for more than one person or device, or opened in a browser; starting one and putting
it behind TLS are in [README.md](../README.md) "Try it".

## Users and folders

A server holds folders, each with its own tree, history and set of chunks, and users, each with tokens of its own,
one per device at best. A user reaches only the folders given to it, at one of three levels: `read` `write` or
`manage`, which is write and also saying who else has access. To anyone else a folder answers as one that does not
exist. `cairn-server init` makes the user `admin`, who manages the folder `cloud`, with its token in the data
directory's `token` file; a server from before accounts gives that file's token the same, managing every folder it
has, the first of them `default`. `cairn init` without `--folder` syncs the one folder its token reaches, and with
several asks which.

A folder's name is what devices, links and commands use. Each user may also call it something of their own, which
only they see in the web, `cairn folders` and wherever else it is named for them: the name of the directory their
first device syncs it into, until they choose another in the web's Settings. Any user adds a folder of their own in
the web, which they manage. A folder's managers rename it in its settings in the web while the server serves, the
administrator on the server with it stopped. Renamed, a folder still answers to its former name, so no device, link
or bookmark made with it breaks, and each device takes the new name up at its next sync.

```sh
# On the server, while it runs or not, but for a rename
cairn-server user add alice --token-file alice.token --data ~/cairn-data
cairn-server user add bob   --token-file bob.token   --data ~/cairn-data
cairn-server folder add alice --manager alice --data ~/cairn-data      # her own
cairn-server folder add team  --manager alice --data ~/cairn-data      # to share
cairn-server grant team bob read --data ~/cairn-data
cairn-server token add bob --label laptop --token-file bob-laptop.token --data ~/cairn-data
cairn-server user list --data ~/cairn-data
cairn-server revoke team bob --data ~/cairn-data
cairn-server token list --data ~/cairn-data; cairn-server token remove <ID> --data ~/cairn-data
cairn-server user password alice --data ~/cairn-data   # for the web, typed twice; --clear takes it away
cairn-server folder list --data ~/cairn-data     # each folder, its head, former names and who has access
cairn-server folder rename team crew --data ~/cairn-data   # with the server stopped; or in the web

# On a device: each folder is a root of its own
cairn folders --server https://cairn.example --token-file bob.token
cairn init --server https://cairn.example --token-file bob.token --folder team ~/Team
cairn token --token-file bob-laptop.token          # this root's token replaced, if the server takes it
cairn access                                     # who has access to this root's folder
cairn access grant carol write                   # a manager shares it; nobody else can
```

A folder a user may only read comes down whole, and nothing made on that user's devices goes up or is lost there:
an edit, a new file or a rename stays as it is, listed by every sync as `read-only`; something deleted there comes
back from the server; where the server changes something also changed there, both stay, the server's at the name.
Moved out of the root, a change is kept and the server's version comes back; once the user may write, what was held
back goes up like any change. `cairn log` says which user made each commit.

A root keeps its token in `.cairn/config.json`. Before a token is removed on the server, give each root that uses it
another with `cairn token`, run in the root or given `--root`: it asks the server with the new token first, keeps
the old one if that does not reach the root's folder, and waits for a running sync to end; the daemon takes the new
one at its next sync, which it starts at once.

## The web interface

The server's address opens it in a browser. From a computer that syncs, the tray's Open in browser, or `cairn web`
in a synced folder, opens it signed in as that device, with nothing to type; elsewhere, sign in with the user's name
and password (`cairn-server user password`) or with a token (`cairn-server token add alice --label browser`).

Each folder is there to browse, with uploads of files and folders, downloads of a file or of a folder as a zip,
previews stepped through by the arrow keys, a file's history with any revision restored, what was deleted brought
back, who has access and the folder's settings; its managers also rename it and share any file or folder in it,
with another user of the server, to read or to write, or by a public link that needs no account, reads only and
may expire. A share with a user is seen in the web, not synced yet. A picture or video shows its thumbnail where
the server made one or a phone sent one, a HEIC's among them. A change made there is a commit like any device's,
refused rather than forced when something changed since it was looked at, and a file replaced there keeps its
mode, owners and attributes. The + beside Folders adds a folder of one's own.

Its Settings choose the theme (or the sun or moon in the top bar), a 12-hour clock or another order of the date,
kept in that browser, and the user's own name for each folder, kept on the server. They also set, change or remove
the user's password, which signs out every other browser it signed in, and list every device and browser signed in
as them, each by a token of its own, to rename or sign out alone. Add a device there shows a QR code and a code,
which a new device trades within ten minutes for a token of its own. The endpoints are in
[docs/protocol.md](protocol.md) "Web".

A public link needs only `/s/` `/web/` and `/v1/links/`. Where the server's address is open to some addresses
alone, a second door in the proxy, open to anyone, can pass just those, and `cairn-server serve --link-url
https://files.example:8443` makes every link name it:

```nginx
server {
    listen 8443 ssl;                         # the same certificate as the server's own door
    client_max_body_size 1k;
    location ~ ^/(s|web|v1/links)/ {
        limit_except GET { deny all; }
        proxy_pass http://127.0.0.1:8733;
        proxy_buffering off;
    }
    location / { return 404; }
}
```
