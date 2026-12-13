// SPDX-License-Identifier: GPL-3.0-only
#include <QDir>
#include <QFile>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTest>

#include "FileSystem.h"
#include "LoggedProcess.h"
#include "sandbox/SandboxLauncher.h"
#include "sandbox/SandboxPathRules.h"

#ifdef Q_OS_WIN
#include <windows.h>
namespace {
bool isTestProcessElevated()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    TOKEN_ELEVATION elevation{};
    DWORD retLen = 0;
    bool elevated = false;
    if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &retLen)) {
        elevated = (elevation.TokenIsElevated != 0);
    }
    CloseHandle(token);
    return elevated;
}
}  // namespace
#endif

class SandboxTest : public QObject {
    Q_OBJECT

   private slots:
    void testPathRulesBlockSensitiveDirs()
    {
        Sandbox::PathRules rules;
        const QString home = QDir::homePath();

        auto sshResult = rules.evaluate(FS::PathCombine(home, ".ssh"), false);
        QCOMPARE(sshResult.decision, Sandbox::PathDecision::Blocked);

        auto rootResult = rules.evaluate(QDir::rootPath(), false);
        QCOMPARE(rootResult.decision, Sandbox::PathDecision::Blocked);

#ifdef Q_OS_WIN
        const QString docs = QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation);
        if (!docs.isEmpty()) {
            auto docsWrite = rules.evaluate(docs, true);
            QCOMPARE(docsWrite.decision, Sandbox::PathDecision::DowngradedToReadOnly);

            auto docsRead = rules.evaluate(docs, false);
            QCOMPARE(docsRead.decision, Sandbox::PathDecision::Allowed);
        }
#endif
    }

    void testSandboxedProcessExecution()
    {
        QString reason;
        if (!Sandbox::SandboxLauncher::isAvailable(&reason)) {
            QSKIP(qPrintable("Sandbox backend unavailable: " + reason));
        }

        QTemporaryDir tempDir;
        QVERIFY(tempDir.isValid());

        const QString instanceRoot = tempDir.path();
        const QString gameRoot = FS::PathCombine(instanceRoot, ".minecraft");
        const QString assetsDir = FS::PathCombine(instanceRoot, "assets");
        const QString nativesDir = FS::PathCombine(instanceRoot, "natives");
        FS::ensureFolderPathExists(gameRoot);
        FS::ensureFolderPathExists(assetsDir);
        FS::ensureFolderPathExists(nativesDir);

        // Create a file inside a separate unshared temp dir that the sandbox should NOT be able to read
        QTemporaryDir secretDir;
        QVERIFY(secretDir.isValid());
        const QString secretFile = FS::PathCombine(secretDir.path(), "secret.txt");
        {
            QFile f(secretFile);
            QVERIFY(f.open(QIODevice::WriteOnly));
            f.write("top-secret");
        }

        // Create a nested JAR-like file outside gameRoot and add it to classPath,
        // mirroring NewLaunch.jar and library JARs whose parent dirs must be traversable
        QTemporaryDir cpDir;
        QVERIFY(cpDir.isValid());
        const QString cpSubDir = FS::PathCombine(cpDir.path(), "jars");
        FS::ensureFolderPathExists(cpSubDir);
        const QString cpFile = FS::PathCombine(cpSubDir, "NewLaunch.jar");
        {
            QFile f(cpFile);
            QVERIFY(f.open(QIODevice::WriteOnly));
            f.write("jar-bytes");
        }

        Sandbox::SandboxConfig config;
        config.instanceId = "unit-test-instance";
        config.instanceRoot = instanceRoot;
        config.gameRoot = gameRoot;
        config.nativesPath = nativesDir;
        config.assetsPath = assetsDir;
        config.classPath = { cpFile };
        config.allowNetwork = false;

        LoggedProcess proc;
        QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        QStringList logMessages;
        QString errorOut;

        QString executable;
        QStringList args;
        bool usingJava = false;
#ifdef Q_OS_WIN
        // Use real Java Path.toRealPath() when available to mirror Fabric Loader's normalizeExistingPath0()
        QString testJava = QStandardPaths::findExecutable("java");
        if (testJava.isEmpty()) {
            const QString bundledJava = QDir::homePath() + "/AppData/Roaming/PrismLauncher/java/java-runtime-delta/bin/java.exe";
            if (QFileInfo::exists(bundledJava)) {
                testJava = bundledJava;
            }
        }
        if (!testJava.isEmpty()) {
            usingJava = true;
            const QString javaSrc = FS::PathCombine(gameRoot, "CheckRealPath.java");
            {
                QFile jf(javaSrc);
                QVERIFY(jf.open(QIODevice::WriteOnly));
                jf.write("import java.net.*;\n"
                         "import java.nio.file.*;\n"
                         "public class CheckRealPath {\n"
                         "  public static void main(String[] args) throws Exception {\n"
                         "    System.out.println(\"SANDBOX=\" + System.getenv(\"INSIDE_MODRINTH_SANDBOX\"));\n"
                         "    Files.writeString(Path.of(\"allowed.txt\"), \"ok\");\n"
                         "    Path real = Path.of(args[0]).toRealPath();\n"
                         "    System.out.println(\"REALPATH=\" + real);\n"
                         "    System.out.println(\"CP_DIR_OK\");\n"
                         "    try {\n"
                         "      Files.readString(Path.of(args[1]));\n"
                         "      System.out.println(\"SECRET_LEAKED\");\n"
                         "    } catch (Exception e) {\n"
                         "      System.out.println(\"SECRET_BLOCKED\");\n"
                         "    }\n"
                         "    try (Socket s = new Socket()) {\n"
                         "      s.connect(new InetSocketAddress(\"1.1.1.1\", 80), 3000);\n"
                         "      System.out.println(\"NET_ALLOWED\");\n"
                         "    } catch (Exception e) {\n"
                         "      System.out.println(\"NET_BLOCKED=\" + e.getClass().getSimpleName() + \": \" + e.getMessage());\n"
                         "    }\n"
                         "  }\n"
                         "}\n");
            }
            executable = testJava;
            config.javaPath = executable;
            args = { javaSrc, QDir::toNativeSeparators(cpFile), QDir::toNativeSeparators(secretFile) };
        } else {
            executable = qEnvironmentVariable("COMSPEC", "C:/Windows/System32/cmd.exe");
            config.javaPath = executable;
            args = { "/c", "echo SANDBOX=%INSIDE_MODRINTH_SANDBOX% && echo ok > allowed.txt && (type " +
                               QDir::toNativeSeparators(cpFile) + " >nul 2>&1 && echo CP_DIR_OK || echo CP_DIR_DENIED) && (type " +
                               QDir::toNativeSeparators(secretFile) + " >nul 2>&1 && echo SECRET_LEAKED || echo SECRET_BLOCKED)" };
        }
#else
        executable = "/bin/sh";
        config.javaPath = executable;
        args = { "-c", "echo SANDBOX=$INSIDE_MODRINTH_SANDBOX && echo ok > allowed.txt && (ls '" +
                           cpSubDir + "' >/dev/null 2>&1 && echo CP_DIR_OK || echo CP_DIR_DENIED) && (cat '" +
                           secretFile + "' >/dev/null 2>&1 && echo SECRET_LEAKED || echo SECRET_BLOCKED)" };
#endif

        Sandbox::SandboxLauncher launcher;
        QVERIFY2(launcher.prepareLaunch(config, proc, executable, args, env, logMessages, errorOut), qPrintable(errorOut));

        bool verifyNetworkBlocked = true;
#ifdef Q_OS_WIN
        // Verify prepareLaunch requests kernel WFP network blocking when allowNetwork is false
        QVERIFY2(args.contains("--block-network"), qPrintable("Expected --block-network in args: " + args.join(' ')));
        const bool allowUac = qEnvironmentVariableIsSet("ARC_SANDBOX_TEST_ALLOW_UAC");
        if (!isTestProcessElevated() && !allowUac) {
            // Non-interactive unprivileged test run: avoid UAC dialog and test filesystem isolation only
            args.removeAll("--block-network");
            args.prepend("--no-elevate");
            verifyNetworkBlocked = false;
        }
#endif

        if (!usingJava) {
            // Remove the prepended JVM -Duser.home= arg since we're running a shell, not java
            args.removeIf([](const QString& a) { return a.startsWith("-D"); });
        }

        proc.setWorkingDirectory(gameRoot);
        proc.setProcessEnvironment(env);

        QString capturedOutput;
        connect(&proc, &LoggedProcess::log, this, [&capturedOutput](const QStringList& lines, MessageLevel) {
            capturedOutput += lines.join('\n') + '\n';
        });

        proc.start(executable, args);
        QVERIFY2(proc.waitForStarted(5000), qPrintable(proc.errorString()));
        QVERIFY(proc.waitForFinished(30000));
        QVERIFY2(proc.exitCode() == 0,
                 qPrintable(QString("exitCode=%1\noutput:\n%2\nlogs:\n%3")
                                .arg(proc.exitCode())
                                .arg(capturedOutput, logMessages.join('\n'))));

        QVERIFY2(capturedOutput.contains("SANDBOX=1"), qPrintable("Output was: " + capturedOutput));
        QVERIFY2(capturedOutput.contains("CP_DIR_OK"), qPrintable("Output was: " + capturedOutput));
        QVERIFY2(capturedOutput.contains("SECRET_BLOCKED"), qPrintable("Output was: " + capturedOutput));
        QVERIFY2(!capturedOutput.contains("SECRET_LEAKED"), qPrintable("Output was: " + capturedOutput));
        if (verifyNetworkBlocked && usingJava) {
            QVERIFY2(capturedOutput.contains("NET_BLOCKED="), qPrintable("Output was: " + capturedOutput));
            QVERIFY2(!capturedOutput.contains("NET_ALLOWED"), qPrintable("Output was: " + capturedOutput));
        }
        QVERIFY(QFileInfo::exists(FS::PathCombine(gameRoot, "allowed.txt")));
    }
};

QTEST_GUILESS_MAIN(SandboxTest)

#include "Sandbox_test.moc"
