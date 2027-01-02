# Setup of Patronus for OpenCode

Sets up the [Patronus plugins for OpenCode](https://github.com/patronus-protect/patronus-security/tree/main/integrations/opencode)
1 and 2. You need [Node](https://nodejs.org) 20 or newer and OpenCode.

```bash
npx @patronus-protect/opencode-setup
```

1. It asks what to check, which large models to use, how closely to look for prompt attacks, and what happens to a tool
   result with an attack in it. For web pages you do not trust, choose `wolf` in the question about prompt attacks.
2. It checks that npm can download the plugins. If not, it changes nothing and names the missing plugin, as OpenCode would
   run on without it.
3. It shows the change to OpenCode's global configuration and writes it after your yes. Comments, other plugins and
   other options stay.
4. It downloads the models once from Hugging Face: 145 MB for Security (4 MB without Wolf Defender Edge),
   272 MB for Moderation (nothing without Tiger Guard), nothing for Privacy.
5. It tries each check:

```text
✓ Privacy: a test text is masked
✓ Security: a prompt attack is blocked
✓ Moderation: an insult is blocked
Patronus is active: Privacy, Security, Moderation.
Start OpenCode. To change this, run the setup again.
```

OpenCode installs the plugins itself at its next start.
