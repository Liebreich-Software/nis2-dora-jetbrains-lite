package com.liebreich.nis2dora.lite.intellij;

import com.intellij.codeInsight.intention.IntentionAction;
import com.intellij.openapi.editor.Document;
import com.intellij.openapi.editor.Editor;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.project.Project;
import com.intellij.psi.PsiDocumentManager;
import com.intellij.psi.PsiFile;
import com.intellij.util.IncorrectOperationException;
import com.liebreich.nis2dora.lite.domain.QuickFixPatch;
import org.jetbrains.annotations.NotNull;

/**
 * 1-click deterministic Alt+Enter remediation action for NIS2 &amp; DORA Compliance Guard Lite.
 */
public final class Nis2DoraLiteQuickFixAction implements IntentionAction, DumbAware {

    private final QuickFixPatch patch;

    public Nis2DoraLiteQuickFixAction(@NotNull QuickFixPatch patch) {
        this.patch = patch;
    }

    @Override
    public @NotNull String getText() {
        return "NIS2/DORA Lite: " + patch.description();
    }

    @Override
    public @NotNull String getFamilyName() {
        return "NIS2 & DORA Compliance Guard Lite";
    }

    @Override
    public boolean isAvailable(@NotNull Project project, Editor editor, PsiFile file) {
        if (file == null || !file.isWritable()) {
            return false;
        }
        Document doc = PsiDocumentManager.getInstance(project).getDocument(file);
        if (doc == null || patch.endOffset() > doc.getTextLength()) {
            return false;
        }
        CharSequence slice = doc.getCharsSequence().subSequence(patch.startOffset(), patch.endOffset());
        return patch.expectedSlice().contentEquals(slice);
    }

    @Override
    public void invoke(@NotNull Project project, Editor editor, PsiFile file) throws IncorrectOperationException {
        if (file == null) {
            return;
        }
        PsiDocumentManager manager = PsiDocumentManager.getInstance(project);
        Document doc = manager.getDocument(file);
        if (doc == null || patch.endOffset() > doc.getTextLength()) {
            return;
        }
        CharSequence slice = doc.getCharsSequence().subSequence(patch.startOffset(), patch.endOffset());
        if (!patch.expectedSlice().contentEquals(slice)) {
            return;
        }
        doc.replaceString(patch.startOffset(), patch.endOffset(), patch.replacement());
        manager.commitDocument(doc);
    }

    @Override
    public boolean startInWriteAction() {
        return true;
    }
}
