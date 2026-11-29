# AgentGuard design

**Status:** approved 2026-11-27.

- Design file: https://www.figma.com/design/u1DEFvvQpSJnjcQZKTY162
  - Cover `14:2`, developer handoff `14:104`
  - Foundations and components: page `1:2`
  - Console screens and prototype: page `1:3`
  - Sign-in and access (#33), approved 2026-11-28: page `24:5341`; its notes frame `25:1486` is binding
- Workflow board: https://www.figma.com/board/n8GuCFsrBnK1IxbuvEVGKW

## Notes
- The prototype is one linear demo script; clicking out of order is not prototyped.
- The wide layout needs a viewport of at least 1900x1060: present in full screen (F11). It includes the identity bar, as the 1920x1080 access frames show. This supersedes the line in note `29:3115` that raises the minimum height by 52 px.
- Since #38 the server says which cap or model block refused a call, so the console shows that cause. The neutral "Budget cap: the call was not made" of the access frames remains where the server withholds it from a client.
- Not tested on a projector or with real browser zoom. All screen values are sample data.
