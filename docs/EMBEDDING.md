# Embedding the findings page

`guet dashboard page` prints one self-contained HTML document: the findings data is inlined, there is no network access and no external resource. A host that offers an html widget can show it in a sandboxed frame (`sandbox="allow-scripts allow-popups"`, no network in its content-security policy).

When the page runs inside a frame it shows action buttons. A button sends a message to the host and nothing else:

```js
parent.postMessage({ type: 'ma:widget-action', name: '<action>', value: '<string>' }, '*')
```

| name | value | what the page asks for |
|---|---|---|
| `scan` | repository name | a read-only scan of that repository |
| `rules` | `approve:<severity>` or `revoke:last` | approve or undo package rules |
| `triage` | base64url(JSON `{a,r,c,x,u,e}`) | acknowledge, accept a risk or reopen one finding |
| `docs` | `open` | open the documentation |

The host decides what each name does. It should accept a message only from its own frame, append the click time (so a remembered value cannot be replayed), check who clicked, and run guet with approvals disabled except for that click. Outside a frame the page is read-only.
