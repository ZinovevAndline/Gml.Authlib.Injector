## Waterfall format field test

Use the JDK 21 instructions in ../nullcord/README.md with src/test/fixtures/waterfall/InitialHandler.java as the sole fixture. Use a separate JVM and use https://example.org/ as the agent root. This fixture uses the static field pattern from PaperMC/Waterfall patch 0040. It drives the agent's real loopback HTTP filter and simulates both remote HTTPS services in this test JVM. It checks valid requests, absent route decisions and replay rejection. No proxy credentials or real accounts are used.
