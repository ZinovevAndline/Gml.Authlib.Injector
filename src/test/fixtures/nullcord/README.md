## Formatted login smoke test

This is a synthetic InitialHandler with the URL template observed on NullCordX 3.11.0. It is not the proprietary proxy. Compile the fixture separately with JDK 21. Use local test metadata in the standard injector prefetched metadata format. No real login or upstream account is used. Run in an isolated test directory with the built agent path in JAR.

```sh
javac -cp "$JAR" -d smoke src/test/fixtures/nullcord/InitialHandler.java
java -Xverify:all -ea -Dauthlibinjector.noLogFile=true -Dandline.providerRouting=true -Dandline.routeDebug=true -Dauthlibinjector.yggdrasil.prefetched="$TEST_METADATA_BASE64" -javaagent:"$JAR"=https://example.org/ -cp smoke net.md_5.bungee.connection.InitialHandler
```

The test checks formatting, the callback running through the actual Java agent, the selected authority, connection ownership and one-time consumption. The optional andline.routeDebug flag only emits fixed stage names, provider and HTTP response status. Do not enable general authlib debug logging with player data.
