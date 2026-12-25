package com.liebreich.nis2dora.lite.intellij;

import com.intellij.ide.BrowserUtil;
import com.intellij.openapi.fileEditor.OpenFileDescriptor;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.vfs.LocalFileSystem;
import com.intellij.openapi.vfs.VirtualFile;
import com.intellij.openapi.wm.ToolWindow;
import com.intellij.openapi.wm.ToolWindowFactory;
import com.intellij.ui.components.JBScrollPane;
import com.intellij.ui.content.Content;
import com.intellij.ui.content.ContentFactory;
import com.intellij.ui.table.JBTable;
import com.liebreich.nis2dora.lite.domain.ComplianceFinding;
import org.jetbrains.annotations.NotNull;

import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Tool Window displaying NIS2 (EU 2022/2555) &amp; DORA (EU 2022/2554) Lite findings
 * with 1-click local audit export, double-click navigation, and optional user-initiated Pro/Check links.
 */
public final class Nis2DoraLiteToolWindowFactory implements ToolWindowFactory, DumbAware {

    private static final String[] COLUMNS = {
            "Severity",
            "Rule ID",
            "Framework / Article",
            "File",
            "Line",
            "Finding"
    };

    @Override
    public void createToolWindowContent(@NotNull Project project, @NotNull ToolWindow toolWindow) {
        JPanel root = new JPanel(new BorderLayout(8, 8));
        JPanel topBar = new JPanel(new BorderLayout(8, 0));
        JLabel statusLabel = new JLabel(
                "NIS2 & DORA Guard Lite (Free · 100% Local Zero-Egress) | Click 'Scan Project & Export Evidence' to inspect."
        );
        JPanel buttonBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 2));
        JButton scanBtn = new JButton("Scan Project & Export Evidence");
        JButton freeCheckBtn = new JButton("Free Online NIS2/DORA Check");
        freeCheckBtn.addActionListener(e -> BrowserUtil.browse(
                "https://liebreichsoftware.com/tools/de/dora-nis2-check/"
        ));
        JButton proBtn = new JButton("NIS2 & DORA Pro (#37721)");
        proBtn.addActionListener(e -> BrowserUtil.browse(
                "https://plugins.jetbrains.com/plugin/37721-nis2--dora-live-compliance-guard"
        ));
        buttonBar.add(scanBtn);
        buttonBar.add(freeCheckBtn);
        buttonBar.add(proBtn);

        topBar.add(statusLabel, BorderLayout.CENTER);
        topBar.add(buttonBar, BorderLayout.EAST);

        DefaultTableModel model = new DefaultTableModel(COLUMNS, 0) {
            private static final long serialVersionUID = 1L;

            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };

        JBTable table = new JBTable(model);
        table.setAutoCreateRowSorter(true);

        List<ComplianceFinding> displayed = new ArrayList<>();
        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() != 2) {
                    return;
                }
                int viewRow = table.getSelectedRow();
                if (viewRow < 0) {
                    return;
                }
                int modelRow = table.convertRowIndexToModel(viewRow);
                if (modelRow < 0 || modelRow >= displayed.size()) {
                    return;
                }
                navigateToFinding(project, displayed.get(modelRow));
            }
        });

        scanBtn.addActionListener(e -> {
            statusLabel.setText("Scanning project locally (0 bytes network egress)...");
            ScanProjectAction.runScanAsync(project, res -> {
                model.setRowCount(0);
                displayed.clear();
                displayed.addAll(res.findings());
                for (ComplianceFinding f : res.findings()) {
                    model.addRow(new Object[]{
                            f.severity().name(),
                            f.ruleId(),
                            f.regulation() + " " + f.article(),
                            f.filePath(),
                            f.line(),
                            f.message()
                    });
                }
                String shortSeal = res.seal().length() >= 12 ? res.seal().substring(0, 12) : res.seal();
                statusLabel.setText(
                        "Scanned " + res.scannedFiles() + " files | "
                                + res.findings().size() + " findings | SHA-256: " + shortSeal + "..."
                );
            });
        });

        root.add(topBar, BorderLayout.NORTH);
        root.add(new JBScrollPane(table), BorderLayout.CENTER);

        Content content = ContentFactory.getInstance().createContent(root, "Compliance Report", false);
        toolWindow.getContentManager().addContent(content);
    }

    private static void navigateToFinding(Project project, ComplianceFinding f) {
        String base = project.getBasePath();
        if (base == null) {
            return;
        }
        Path full = Path.of(base).resolve(f.filePath());
        VirtualFile vf = LocalFileSystem.getInstance().findFileByNioFile(full);
        if (vf != null) {
            new OpenFileDescriptor(project, vf, Math.max(0, f.line() - 1), 0).navigate(true);
        }
    }
}
