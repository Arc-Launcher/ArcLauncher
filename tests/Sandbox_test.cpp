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

        Sandbox::SandboxConfig config;
        config.instanceId = "unit-test-instance";
        config.instanceRoot = instanceRoot;
        config.gameRoot = gameRoot;
        config.nativesPath = nativesDir;
        config.assetsPath = assetsDir;
        config.allowNetwork = false;

        LoggedProcess proc;
        QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        QStringList logMessages;
        QString errorOut;

#ifdef Q_OS_WIN
        QString executable = qEnvironmentVariable("COMSPEC", "C:/Windows/System32/cmd.exe");
        config.javaPath = executable;
        QStringList args = { "/c", "echo SANDBOX=%INSIDE_MODRINTH_SANDBOX% && echo ok > allowed.txt && (type " +
                                       QDir::toNativeSeparators(secretFile) + " >nul 2>&1 && echo SECRET_LEAKED || echo SECRET_BLOCKED)" };
#else
        QString executable = "/bin/sh";
        config.javaPath = executable;
        QStringList args = { "-c", "echo SANDBOX=$INSIDE_MODRINTH_SANDBOX && echo ok > allowed.txt && (cat '" +
                                       secretFile + "' >/dev/null 2>&1 && echo SECRET_LEAKED || echo SECRET_BLOCKED)" };
#endif

        Sandbox::SandboxLauncher launcher;
        QVERIFY2(launcher.prepareLaunch(config, proc, executable, args, env, logMessages, errorOut), qPrintable(errorOut));

        // Remove the prepended JVM -Duser.home= arg since we're running a shell, not java
        args.removeIf([](const QString& a) { return a.startsWith("-D"); });

        proc.setWorkingDirectory(gameRoot);
        proc.setProcessEnvironment(env);

        QString capturedOutput;
        connect(&proc, &LoggedProcess::log, this, [&capturedOutput](const QStringList& lines, MessageLevel) {
            capturedOutput += lines.join('\n') + '\n';
        });

        proc.start(executable, args);
        QVERIFY2(proc.waitForStarted(5000), qPrintable(proc.errorString()));
        QVERIFY(proc.waitForFinished(10000));
        QVERIFY2(proc.exitCode() == 0,
                 qPrintable(QString("exitCode=%1\noutput:\n%2\nlogs:\n%3")
                                .arg(proc.exitCode())
                                .arg(capturedOutput, logMessages.join('\n'))));

        QVERIFY2(capturedOutput.contains("SANDBOX=1"), qPrintable("Output was: " + capturedOutput));
        QVERIFY2(capturedOutput.contains("SECRET_BLOCKED"), qPrintable("Output was: " + capturedOutput));
        QVERIFY2(!capturedOutput.contains("SECRET_LEAKED"), qPrintable("Output was: " + capturedOutput));
        QVERIFY(QFileInfo::exists(FS::PathCombine(gameRoot, "allowed.txt")));
    }
};

QTEST_GUILESS_MAIN(SandboxTest)

#include "Sandbox_test.moc"
