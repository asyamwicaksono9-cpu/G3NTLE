# security policy

G3NTLE is a small local tool, nothing runs on a server, there is no telemetry
and no account system. the main things worth reporting here:

- the `ai.py` module reads `G3NTLE_API_KEY` from the environment. if you find
  a way that key could leak (it shouldn't leave your machine), that's a bug.
- output files land in `out/` by default. if the tool writes somewhere it
  shouldn't, report it.

to report something security-related, open a private security advisory
(Security tab -> Advisories) or email asyamwicaksono9@gmail.com.

please don't open a public issue for something exploitable.
