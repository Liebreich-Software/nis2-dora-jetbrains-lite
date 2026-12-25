package com.liebreich.nis2dora.lite.intellij;

import com.intellij.openapi.ui.Messages;
import com.intellij.openapi.vcs.CheckinProjectPanel;
import com.intellij.openapi.vcs.changes.CommitContext;
import com.intellij.openapi.vcs.checkin.CheckinHandler;
import com.intellij.openapi.vcs.checkin.CheckinHandlerFactory;
import com.intellij.openapi.vcs.ui.RefreshableOnComponent;
import com.intellij.openapi.vfs.VfsUtilCore;
import com.intellij.openapi.vfs.VirtualFile;
import com.intellij.ui.components.JBCheckBox;
import com.liebreich.nis2dora.lite.domain.ComplianceFinding;
import com.liebreich.nis2dora.lite.domain.Nis2DoraAnalyzer;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import javax.swing.JComponent;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Optional zero-egress Pre-Commit Compliance Gate blocking CRITICAL/HIGH NIS2 &amp; DORA regressions.
 * Uses direct VFS reads (zero deprecated ReadAction API usages across IntelliJ 2024.2 through 2026.3+).
 */
public final class Nis2DoraLiteCheckinHandlerFactory extends CheckinHandlerFactory {

    @Override
    public @NotNull CheckinHandler createHandler(@NotNull CheckinProjectPanel panel, @NotNull CommitContext context) {
        return new Nis2DoraLiteCheckinHandler(panel);
    }

    private static final class Nis2DoraLiteCheckinHandler extends CheckinHandler {
        private final CheckinProjectPanel panel;
        private boolean enabled = true;

        private Nis2DoraLiteCheckinHandler(CheckinProjectPanel panel) {
            this.panel = panel;
        }

        @Override
        public @Nullable RefreshableOnComponent getBeforeCheckinConfigurationPanel() {
            JBCheckBox checkBox = new JBCheckBox(
                    "Check staged files with NIS2 & DORA Compliance Guard Lite (Free · Zero-Egress)",
                    enabled
            );
            return new RefreshableOnComponent() {
                @Override
                public JComponent getComponent() {
                    return checkBox;
                }

                @Override
                public void saveState() {
                    enabled = checkBox.isSelected();
                }

                @Override
                public void restoreState() {
                    checkBox.setSelected(enabled);
                }
            };
        }

        @Override
        public ReturnResult beforeCheckin() {
            if (!enabled || !MarketplaceLicenseGuard.isExecutionPermitted()) {
                return ReturnResult.COMMIT;
            }
            List<ComplianceFinding> blockers = new ArrayList<>();
            for (VirtualFile vf : panel.getVirtualFiles()) {
                if (vf == null || vf.isDirectory() || !vf.isValid() || vf.getFileType().isBinary()) {
                    continue;
                }
                if (!Nis2DoraAnalyzer.isScannable(vf.getPath(), vf.getLength(), false)) {
                    continue;
                }
                try {
                    String text = VfsUtilCore.loadText(vf);
                    for (ComplianceFinding f : Nis2DoraAnalyzer.analyze(vf.getName(), text)) {
                        if (f.severity().isPreCommitBlocker()) {
                            blockers.add(f);
                        }
                    }
                } catch (IOException ignored) {
                    // skip unreadable files
                }
            }
            if (blockers.isEmpty()) {
                return ReturnResult.COMMIT;
            }
            int choice = Messages.showYesNoDialog(
                    panel.getProject(),
                    "NIS2 & DORA Guard Lite detected " + blockers.size() + " CRITICAL/HIGH compliance issue(s) in staged files.\n"
                            + "First finding: [" + blockers.get(0).ruleId() + "] " + blockers.get(0).filePath() + ":" + blockers.get(0).line()
                            + " — " + blockers.get(0).message() + "\n\nCancel commit to fix with Alt+Enter Quick-Fix?",
                    "NIS2 & DORA Lite Pre-Commit Gate",
                    "Cancel Commit (Recommended)",
                    "Commit Anyway",
                    Messages.getWarningIcon()
            );
            return choice == Messages.YES ? ReturnResult.CANCEL : ReturnResult.COMMIT;
        }
    }
}
