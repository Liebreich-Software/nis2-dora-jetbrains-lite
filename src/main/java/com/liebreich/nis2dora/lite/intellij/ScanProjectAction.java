package com.liebreich.nis2dora.lite.intellij;

import com.intellij.openapi.actionSystem.ActionUpdateThread;
import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.progress.ProgressIndicator;
import com.intellij.openapi.progress.Task;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.Messages;
import com.liebreich.nis2dora.lite.domain.ComplianceFinding;
import com.liebreich.nis2dora.lite.domain.EvidenceExporter;
import com.liebreich.nis2dora.lite.domain.Nis2DoraAnalyzer;
import org.jetbrains.annotations.NotNull;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.stream.Stream;

/**
 * Background local zero-egress project scan action producing OWASP-safe SHA-256 CSV &amp; Markdown evidence.
 */
public final class ScanProjectAction extends AnAction implements DumbAware {

    private static final int MAX_FILES = 2500;

    @Override
    public @NotNull ActionUpdateThread getActionUpdateThread() {
        return ActionUpdateThread.BGT;
    }

    @Override
    public void update(@NotNull AnActionEvent e) {
        e.getPresentation().setEnabledAndVisible(e.getProject() != null);
    }

    @Override
    public void actionPerformed(@NotNull AnActionEvent e) {
        Project project = e.getProject();
        if (project == null) {
            return;
        }
        runScanAsync(project, res -> Messages.showInfoMessage(
                project,
                "NIS2 & DORA Guard Lite Scan Complete (Free · 100% Zero-Egress)\n\n"
                        + "Scanned files: " + res.scannedFiles()
                        + "\nTotal findings: " + res.findings().size()
                        + "\nSHA-256 Seal (CSV): " + res.seal()
                        + "\nExported to: " + res.outputDir(),
                "NIS2 & DORA Guard Lite — Evidence Report"
        ));
    }

    public record ScanResult(int scannedFiles, List<ComplianceFinding> findings, String outputDir, String seal) {
    }

    public static void runScanAsync(@NotNull Project project, @NotNull Consumer<ScanResult> onCompleteOnEdt) {
        new Task.Backgroundable(project, "NIS2 & DORA Guard Lite: Running Local Zero-Egress Audit", true) {
            @Override
            public void run(@NotNull ProgressIndicator indicator) {
                indicator.setIndeterminate(true);
                indicator.setText("Scanning project configs, Dockerfiles, K8s, security.txt, SBOMs & RoI CSVs...");
                ScanResult result = runScanDetailed(project, indicator);
                ApplicationManager.getApplication().invokeLater(() -> onCompleteOnEdt.accept(result));
            }
        }.queue();
    }

    public static ScanResult runScanDetailed(Project project, ProgressIndicator indicator) {
        String basePath = project.getBasePath();
        if (basePath == null) {
            return new ScanResult(0, List.of(), "N/A", "");
        }
        Path root = Path.of(basePath);
        List<ComplianceFinding> all = new ArrayList<>();
        int scanned = 0;

        try (Stream<Path> walk = Files.walk(root, 8)) {
            List<Path> regularFiles = walk.filter(Files::isRegularFile).toList();
            for (Path p : regularFiles) {
                if ((indicator != null && indicator.isCanceled()) || scanned >= MAX_FILES) {
                    break;
                }
                String abs = p.toString();
                long size = Files.size(p);
                if (!Nis2DoraAnalyzer.isScannable(abs, size, false)) {
                    continue;
                }
                try {
                    String content = Files.readString(p, StandardCharsets.UTF_8);
                    String rel = root.relativize(p).toString();
                    all.addAll(Nis2DoraAnalyzer.analyze(rel, content));
                    scanned++;
                } catch (IOException ignored) {
                    // skip unreadable/non-UTF-8 files
                }
            }
            Path outDir = root.resolve(".nis2-dora-evidence");
            Files.createDirectories(outDir);
            String csv = EvidenceExporter.toCsv(all);
            String md = EvidenceExporter.toMarkdownWithSeal(all);
            Files.writeString(outDir.resolve("nis2-dora-findings.csv"), csv, StandardCharsets.UTF_8);
            Files.writeString(outDir.resolve("nis2-dora-report.md"), md, StandardCharsets.UTF_8);
            String seal = EvidenceExporter.sha256Hex(csv);
            return new ScanResult(scanned, all, outDir.toString(), seal);
        } catch (IOException ex) {
            return new ScanResult(scanned, all, "Scan failed: " + ex.getMessage(), "");
        }
    }
}
