package com.liebreich.nis2dora.lite.intellij;

import com.intellij.lang.annotation.AnnotationBuilder;
import com.intellij.lang.annotation.AnnotationHolder;
import com.intellij.lang.annotation.ExternalAnnotator;
import com.intellij.lang.annotation.HighlightSeverity;
import com.intellij.openapi.editor.Editor;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.util.TextRange;
import com.intellij.openapi.vfs.VirtualFile;
import com.intellij.psi.PsiFile;
import com.liebreich.nis2dora.lite.domain.ComplianceFinding;
import com.liebreich.nis2dora.lite.domain.EvidenceExporter;
import com.liebreich.nis2dora.lite.domain.Nis2DoraAnalyzer;
import com.liebreich.nis2dora.lite.domain.QuickFixPatch;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.util.List;

/**
 * Universal zero-egress ExternalAnnotator running on Language.ANY via com.intellij.modules.platform only.
 */
public final class Nis2DoraLiteExternalAnnotator
        extends ExternalAnnotator<Nis2DoraLiteExternalAnnotator.Input, List<ComplianceFinding>>
        implements DumbAware {

    public record Input(String filePath, String text) {
    }

    @Override
    public @Nullable Input collectInformation(@NotNull PsiFile file) {
        if (!MarketplaceLicenseGuard.isExecutionPermitted()) {
            return null;
        }
        VirtualFile vf = file.getVirtualFile();
        String path = vf != null ? vf.getPath() : file.getName();
        boolean binary = vf != null && vf.getFileType().isBinary();
        long len = vf != null ? vf.getLength() : file.getTextLength();
        if (!Nis2DoraAnalyzer.isScannable(path, len, binary)) {
            return null;
        }
        String text = file.getText();
        if (text == null || text.isBlank()) {
            return null;
        }
        return new Input(path, text);
    }

    @Override
    public @Nullable Input collectInformation(@NotNull PsiFile file, @NotNull Editor editor, boolean hasErrors) {
        return collectInformation(file);
    }

    @Override
    public @Nullable List<ComplianceFinding> doAnnotate(Input collectedInfo) {
        if (collectedInfo == null) {
            return null;
        }
        return Nis2DoraAnalyzer.analyze(collectedInfo.filePath(), collectedInfo.text());
    }

    @Override
    public void apply(@NotNull PsiFile file, List<ComplianceFinding> findings, @NotNull AnnotationHolder holder) {
        if (findings == null || findings.isEmpty()) {
            return;
        }
        int docLen = file.getTextLength();
        for (ComplianceFinding f : findings) {
            int start = Math.max(0, Math.min(f.startOffset(), Math.max(0, docLen - 1)));
            int end = Math.max(start, Math.min(f.endOffset(), docLen));
            if (end <= start && start < docLen) {
                end = start + 1;
            }
            if (start >= docLen) {
                continue;
            }
            HighlightSeverity sev = switch (f.severity()) {
                case CRITICAL, HIGH -> HighlightSeverity.ERROR;
                case MEDIUM -> HighlightSeverity.WARNING;
                case LOW -> HighlightSeverity.WEAK_WARNING;
            };
            String msg = "[" + f.ruleId() + " | " + f.regulation() + " " + f.article() + "] " + f.message();
            String tooltip = "<html><b>[" + EvidenceExporter.escapeHtml(f.ruleId()) + "] "
                    + EvidenceExporter.escapeHtml(f.regulation() + " " + f.article()) + "</b><br>"
                    + EvidenceExporter.escapeHtml(f.message()) + "<br><br>"
                    + "<b>Fix:</b> " + EvidenceExporter.escapeHtml(f.remediation())
                    + "<br><i>Suppress with: nis2-dora-ignore: " + EvidenceExporter.escapeHtml(f.ruleId()) + "</i></html>";

            AnnotationBuilder builder = holder.newAnnotation(sev, msg)
                    .range(new TextRange(start, end))
                    .tooltip(tooltip);
            for (QuickFixPatch patch : f.quickFixes()) {
                builder = builder.withFix(new Nis2DoraLiteQuickFixAction(patch));
            }
            builder.create();
        }
    }
}
