import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Properties;

/**
 * Dynamic Merkle Tree demo with SHA-256, proofs, tamper checks, persisted data,
 * and comparison against a separately stored trusted root.
 *
 * Local demo files are stored in: ${user.home}/.dynamic-merkle-tree/
 * blocks.txt            - Base64-encoded UTF-8 data blocks, one per line
 * trusted-root.properties - trusted root metadata, updated only by explicit user action
 *
 * IMPORTANT: This demonstrates persistent baselines, not tamper-proof storage.
 * A user who can modify both files can replace the baseline too. For stronger
 * assurance, protect/backup the trusted-root file separately or store/sign it
 * using an external trusted system.
 */
public class DynamicMerkleTreeUI extends JFrame {

    // ----------------------------- Merkle tree -----------------------------
    public static final class ProofStep {
        public final String siblingHash;
        /** true means the sibling is on the left of the running hash. */
        public final boolean isLeft;
        public ProofStep(String siblingHash, boolean isLeft) {
            this.siblingHash = siblingHash;
            this.isLeft = isLeft;
        }
    }

    private static final class MerkleTree {
        private final List<String> leaves = new ArrayList<>();
        private List<List<String>> levels = new ArrayList<>();

        MerkleTree(List<String> blocks) {
            if (blocks == null || blocks.isEmpty()) {
                throw new IllegalArgumentException("At least one data block is required.");
            }
            for (String block : blocks) {
                if (block == null) throw new IllegalArgumentException("Block data cannot be null.");
                leaves.add(block);
            }
            rebuild();
        }

        private static String sha256(String input) {
            try {
                byte[] bytes = MessageDigest.getInstance("SHA-256")
                        .digest(input.getBytes(StandardCharsets.UTF_8));
                StringBuilder out = new StringBuilder(bytes.length * 2);
                for (byte b : bytes) out.append(String.format("%02x", b & 0xff));
                return out.toString();
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 is not available.", e);
            }
        }

        static String hashLeaf(String data) { return sha256(data); }
        private static String hashPair(String left, String right) {
            // Prefix-free fixed-length SHA-256 child hashes are concatenated.
            return sha256(left + right);
        }

        private void rebuild() {
            levels = new ArrayList<>();
            List<String> current = new ArrayList<>();
            for (String block : leaves) current.add(hashLeaf(block));
            levels.add(current);
            while (current.size() > 1) {
                List<String> next = new ArrayList<>();
                for (int i = 0; i < current.size(); i += 2) {
                    String left = current.get(i);
                    String right = (i + 1 < current.size()) ? current.get(i + 1) : left;
                    next.add(hashPair(left, right));
                }
                levels.add(next);
                current = next;
            }
        }

        void addBlock(String data) {
            requireData(data);
            leaves.add(data);
            rebuild();
        }

        void updateBlock(int index, String data) {
            checkIndex(index);
            requireData(data);
            leaves.set(index, data);
            rebuild();
        }

        private static void requireData(String data) {
            if (data == null || data.trim().isEmpty())
                throw new IllegalArgumentException("Block data cannot be empty.");
        }
        private void checkIndex(int index) {
            if (index < 0 || index >= leaves.size()) throw new IndexOutOfBoundsException("Invalid block index.");
        }
        String getRoot() { return levels.get(levels.size() - 1).get(0); }
        int getHeight() { return levels.size(); }
        int size() { return leaves.size(); }
        String getBlock(int index) { checkIndex(index); return leaves.get(index); }
        List<String> getBlocksCopy() { return new ArrayList<>(leaves); }

        List<ProofStep> getProof(int index) {
            checkIndex(index);
            List<ProofStep> proof = new ArrayList<>();
            int position = index;
            for (int level = 0; level < levels.size() - 1; level++) {
                List<String> hashes = levels.get(level);
                boolean currentIsRight = (position % 2 == 1);
                int sibling = currentIsRight ? position - 1 : position + 1;
                if (sibling >= hashes.size()) sibling = position;
                proof.add(new ProofStep(hashes.get(sibling), currentIsRight));
                position /= 2;
            }
            return proof;
        }

        static boolean verifyProof(String data, List<ProofStep> proof, String expectedRoot) {
            if (data == null || proof == null || expectedRoot == null || expectedRoot.isEmpty()) return false;
            String hash = hashLeaf(data);
            for (ProofStep step : proof) {
                hash = step.isLeft ? hashPair(step.siblingHash, hash) : hashPair(hash, step.siblingHash);
            }
            return hash.equalsIgnoreCase(expectedRoot);
        }
    }

    // ----------------------------- Storage -----------------------------
    private final Path storageDir = Paths.get(System.getProperty("user.home"), ".dynamic-merkle-tree");
    private final Path blocksFile = storageDir.resolve("blocks.txt");
    private final Path trustedRootFile = storageDir.resolve("trusted-root.properties");
    private String trustedRoot = null;
    private String trustedRootTimestamp = null;
    private String trustedRootBlockCount = null;
    private MerkleTree tree;

    private void ensureStorageDirectory() throws IOException {
        Files.createDirectories(storageDir);
    }

    private List<String> loadBlocks() throws IOException {
        if (!Files.exists(blocksFile)) {
            List<String> defaults = new ArrayList<>();
            defaults.add("Block A"); defaults.add("Block B");
            defaults.add("Block C"); defaults.add("Block D");
            saveBlocks(defaults);
            return defaults;
        }
        List<String> result = new ArrayList<>();
        for (String line : Files.readAllLines(blocksFile, StandardCharsets.UTF_8)) {
            if (!line.isEmpty()) {
                try {
                    result.add(new String(Base64.getDecoder().decode(line), StandardCharsets.UTF_8));
                } catch (IllegalArgumentException e) {
                    throw new IOException("The saved blocks file is invalid. It was not loaded.", e);
                }
            }
        }
        if (result.isEmpty()) throw new IOException("The saved blocks file contains no blocks. Restore it or remove it to start with demo data.");
        return result;
    }

    private void saveBlocks(List<String> blocks) throws IOException {
        ensureStorageDirectory();
        List<String> encoded = new ArrayList<>();
        for (String block : blocks) encoded.add(Base64.getEncoder().encodeToString(block.getBytes(StandardCharsets.UTF_8)));
        atomicWrite(blocksFile, String.join(System.lineSeparator(), encoded) + System.lineSeparator());
    }

    private void loadTrustedRoot() throws IOException {
        trustedRoot = null;
        trustedRootTimestamp = null;
        trustedRootBlockCount = null;
        if (!Files.exists(trustedRootFile)) return;
        Properties p = new Properties();
        try (java.io.Reader reader = Files.newBufferedReader(trustedRootFile, StandardCharsets.UTF_8)) {
            p.load(reader);
        }
        String root = p.getProperty("root", "").trim();
        if (!root.matches("[0-9a-fA-F]{64}")) {
            throw new IOException("Trusted-root file is malformed. Baseline has NOT been silently replaced.");
        }
        trustedRoot = root.toLowerCase();
        trustedRootTimestamp = p.getProperty("createdAt", "unknown");
        trustedRootBlockCount = p.getProperty("blockCount", "unknown");
    }

    private void saveTrustedRoot(String root, int blockCount) throws IOException {
        ensureStorageDirectory();
        Properties p = new Properties();
        p.setProperty("root", root);
        p.setProperty("blockCount", Integer.toString(blockCount));
        p.setProperty("createdAt", Instant.now().toString());
        p.setProperty("algorithm", "SHA-256 Merkle Tree");
        StringBuilder text = new StringBuilder();
        text.append("# Trusted Merkle baseline. Protect this file separately from blocks.txt.\n");
        for (String key : List.of("algorithm", "root", "blockCount", "createdAt")) {
            text.append(key).append('=').append(p.getProperty(key)).append('\n');
        }
        atomicWrite(trustedRootFile, text.toString());
        loadTrustedRoot();
    }

    private void atomicWrite(Path target, String content) throws IOException {
        Path temp = target.resolveSibling(target.getFileName().toString() + ".tmp");
        Files.writeString(temp, content, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
        try {
            Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    // ----------------------------- Theme and UI state -----------------------------
    private static final Color BACKGROUND = new Color(15, 23, 42);
    private static final Color CARD = new Color(30, 41, 59);
    private static final Color CARD_LIGHT = new Color(51, 65, 85);
    private static final Color PRIMARY = new Color(59, 130, 246);
    private static final Color SUCCESS = new Color(34, 197, 94);
    private static final Color DANGER = new Color(239, 68, 68);
    private static final Color WARNING = new Color(245, 158, 11);
    private static final Color TEXT = new Color(241, 245, 249);
    private static final Color MUTED = new Color(148, 163, 184);

    private JTextArea dataInput;
    private JTextField indexField, updateField;
    private JLabel rootLabel, blockCountLabel, heightLabel, statusLabel, baselineLabel;
    private JTable dataTable;
    private JTextArea outputArea;

    public DynamicMerkleTreeUI() throws IOException {
        setTitle("Dynamic Merkle Tree — Persistent Integrity Verification");
        setSize(1320, 850);
        setMinimumSize(new Dimension(1050, 700));
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLocationRelativeTo(null);
        ensureStorageDirectory();
        tree = new MerkleTree(loadBlocks());
        loadTrustedRoot();
        buildUI();
        refreshUI();
        showStartupIntegrityStatus();
    }

    private void buildUI() {
        JPanel main = new JPanel(new BorderLayout(15, 15));
        main.setBackground(BACKGROUND);
        main.setBorder(new EmptyBorder(18, 18, 18, 18));
        main.add(createHeader(), BorderLayout.NORTH);
        JPanel center = new JPanel(new BorderLayout(15, 15));
        center.setOpaque(false);
        center.add(createLeftPanel(), BorderLayout.WEST);
        center.add(createRightPanel(), BorderLayout.CENTER);
        main.add(center, BorderLayout.CENTER);
        main.add(createStatusBar(), BorderLayout.SOUTH);
        setContentPane(main);
    }

    private JPanel createHeader() {
        JPanel panel = new JPanel(new BorderLayout()); panel.setOpaque(false);
        JLabel title = new JLabel("Dynamic Merkle Tree");
        title.setForeground(TEXT); title.setFont(new Font("SansSerif", Font.BOLD, 28));
        JLabel subtitle = new JLabel("SHA-256 Data Integrity • Persistent Trusted Root • Tamper Detection");
        subtitle.setForeground(MUTED); subtitle.setFont(new Font("SansSerif", Font.PLAIN, 14));
        JPanel text = new JPanel(); text.setOpaque(false); text.setLayout(new BoxLayout(text, BoxLayout.Y_AXIS));
        text.add(title); text.add(Box.createVerticalStrut(5)); text.add(subtitle);
        panel.add(text, BorderLayout.WEST);
        return panel;
    }

    private JPanel createLeftPanel() {
        JPanel panel = new JPanel(); panel.setPreferredSize(new Dimension(335, 0)); panel.setBackground(CARD);
        panel.setBorder(new EmptyBorder(14, 14, 14, 14)); panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));
        panel.add(createSectionTitle("Add Data Block"));
        dataInput = new JTextArea(3, 20); styleTextArea(dataInput);
        JScrollPane inputScroll = new JScrollPane(dataInput); inputScroll.setBorder(null); inputScroll.setPreferredSize(new Dimension(290, 75));
        inputScroll.setMaximumSize(new Dimension(Integer.MAX_VALUE, 75)); panel.add(inputScroll); panel.add(Box.createVerticalStrut(8));
        JButton addButton = createButton("Add Block", PRIMARY); addButton.addActionListener(e -> addBlock()); panel.add(addButton);
        panel.add(Box.createVerticalStrut(17));
        panel.add(createSectionTitle("Update Block"));
        JLabel indexLabel = new JLabel("Block Index (0-based)"); indexLabel.setForeground(MUTED); panel.add(indexLabel);
        indexField = new JTextField(); styleTextField(indexField); panel.add(indexField); panel.add(Box.createVerticalStrut(6));
        JLabel updateLabel = new JLabel("New Data"); updateLabel.setForeground(MUTED); panel.add(updateLabel);
        updateField = new JTextField(); styleTextField(updateField); panel.add(updateField); panel.add(Box.createVerticalStrut(8));
        JButton updateButton = createButton("Update Block", WARNING); updateButton.addActionListener(e -> updateBlock()); panel.add(updateButton);
        panel.add(Box.createVerticalStrut(17)); panel.add(createSectionTitle("Verification"));
        JButton compareButton = createButton("Compare With Trusted Root", SUCCESS); compareButton.addActionListener(e -> compareTrustedRoot(true)); panel.add(compareButton);
        panel.add(Box.createVerticalStrut(7));
        JButton verifyButton = createButton("Verify Selected Block", SUCCESS); verifyButton.addActionListener(e -> verifySelectedBlock()); panel.add(verifyButton);
        panel.add(Box.createVerticalStrut(7));
        JButton proofButton = createButton("Generate Merkle Proof", PRIMARY); proofButton.addActionListener(e -> generateProof()); panel.add(proofButton);
        panel.add(Box.createVerticalStrut(7));
        JButton tamperButton = createButton("Tamper Detection", DANGER); tamperButton.addActionListener(e -> tamperDetection()); panel.add(tamperButton);
        panel.add(Box.createVerticalStrut(17)); panel.add(createSectionTitle("Trusted Baseline"));
        JButton baselineButton = createButton("Establish / Update Trusted Root", WARNING); baselineButton.addActionListener(e -> updateTrustedBaseline()); panel.add(baselineButton);
        panel.add(Box.createVerticalStrut(6));
        JLabel storage = new JLabel("Data persists after restart"); storage.setForeground(MUTED); storage.setFont(new Font("SansSerif", Font.PLAIN, 11)); panel.add(storage);
        panel.add(Box.createVerticalGlue());
        return panel;
    }

    private JPanel createRightPanel() {
        JPanel panel = new JPanel(new BorderLayout(10, 10)); panel.setOpaque(false);
        panel.add(createInfoCards(), BorderLayout.NORTH);
        panel.add(createDataTable(), BorderLayout.CENTER);
        outputArea = new JTextArea(); styleTextArea(outputArea); outputArea.setEditable(false);
        outputArea.setFont(new Font("Monospaced", Font.PLAIN, 12)); outputArea.setRows(8);
        JScrollPane outputScroll = new JScrollPane(outputArea);
        outputScroll.setBorder(BorderFactory.createTitledBorder(BorderFactory.createLineBorder(CARD_LIGHT), "Verification Output", 0, 0,
                new Font("SansSerif", Font.BOLD, 13), MUTED));
        outputScroll.setPreferredSize(new Dimension(0, 205)); panel.add(outputScroll, BorderLayout.SOUTH);
        return panel;
    }

    private JPanel createInfoCards() {
        JPanel cards = new JPanel(new GridLayout(1, 4, 10, 0)); cards.setOpaque(false);
        JPanel rootCard = createCard(); JLabel rootTitle = cardTitle("CURRENT MERKLE ROOT");
        rootLabel = new JLabel(); rootLabel.setForeground(PRIMARY); rootLabel.setFont(new Font("Monospaced", Font.BOLD, 12));
        rootCard.add(rootTitle); rootCard.add(Box.createVerticalStrut(8)); rootCard.add(rootLabel); cards.add(rootCard);
        JPanel countCard = createCard(); countCard.add(cardTitle("DATA BLOCKS")); blockCountLabel = cardValue(); countCard.add(Box.createVerticalStrut(5)); countCard.add(blockCountLabel); cards.add(countCard);
        JPanel heightCard = createCard(); heightCard.add(cardTitle("TREE LEVELS")); heightLabel = cardValue(); heightCard.add(Box.createVerticalStrut(5)); heightCard.add(heightLabel); cards.add(heightCard);
        JPanel baselineCard = createCard(); baselineCard.add(cardTitle("TRUSTED BASELINE")); baselineLabel = new JLabel(); baselineLabel.setFont(new Font("SansSerif", Font.BOLD, 14)); baselineCard.add(Box.createVerticalStrut(5)); baselineCard.add(baselineLabel); cards.add(baselineCard);
        return cards;
    }

    private JPanel createDataTable() {
        JPanel panel = new JPanel(new BorderLayout()); panel.setBackground(CARD);
        panel.setBorder(BorderFactory.createTitledBorder(BorderFactory.createLineBorder(CARD_LIGHT), "Data Blocks & SHA-256 Leaf Hashes", 0, 0,
                new Font("SansSerif", Font.BOLD, 13), MUTED));
        DefaultTableModel model = new DefaultTableModel(new Object[]{"Index", "Data", "SHA-256 Hash"}, 0) {
            @Override public boolean isCellEditable(int row, int column) { return false; }
        };
        dataTable = new JTable(model); dataTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        dataTable.setBackground(CARD_LIGHT); dataTable.setForeground(TEXT); dataTable.setGridColor(CARD);
        dataTable.setRowHeight(27); dataTable.setSelectionBackground(PRIMARY); dataTable.setSelectionForeground(Color.WHITE);
        dataTable.getTableHeader().setBackground(CARD); dataTable.getTableHeader().setForeground(TEXT);
        dataTable.getTableHeader().setFont(new Font("SansSerif", Font.BOLD, 12));
        dataTable.getColumnModel().getColumn(0).setPreferredWidth(45);
        dataTable.getColumnModel().getColumn(1).setPreferredWidth(200);
        dataTable.getColumnModel().getColumn(2).setPreferredWidth(430);
        dataTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting() && dataTable.getSelectedRow() >= 0) {
                int row = dataTable.convertRowIndexToModel(dataTable.getSelectedRow());
                indexField.setText(String.valueOf(dataTable.getModel().getValueAt(row, 0)));
                updateField.setText(String.valueOf(dataTable.getModel().getValueAt(row, 1)));
            }
        });
        panel.add(new JScrollPane(dataTable), BorderLayout.CENTER);
        return panel;
    }

    private JPanel createStatusBar() {
        JPanel panel = new JPanel(new BorderLayout()); panel.setOpaque(false); panel.setBorder(new EmptyBorder(5, 0, 0, 0));
        statusLabel = new JLabel("Ready"); statusLabel.setForeground(MUTED); panel.add(statusLabel, BorderLayout.WEST);
        JLabel algorithm = new JLabel("Algorithm: SHA-256"); algorithm.setForeground(MUTED); panel.add(algorithm, BorderLayout.EAST);
        return panel;
    }

    // ----------------------------- Actions -----------------------------
    private void addBlock() {
        String data = dataInput.getText();
        if (data == null || data.trim().isEmpty()) { showError("Please enter data."); return; }
        String oldRoot = tree.getRoot();
        try {
            tree.addBlock(data);
            saveBlocks(tree.getBlocksCopy());
            dataInput.setText(""); refreshUI();
            outputArea.setText("DATA ADDED\n\nBlock index: " + (tree.size() - 1) + "\nData:\n" + data +
                    "\n\nPrevious root:\n" + oldRoot + "\n\nNew root:\n" + tree.getRoot() +
                    "\n\nTrusted baseline was NOT changed. Compare with the saved root to detect this change.");
            compareTrustedRoot(false);
            setStatus("Block added and saved. Trusted baseline unchanged.", WARNING);
        } catch (Exception ex) { showError("Could not save block: " + ex.getMessage()); }
    }

    private void updateBlock() {
        try {
            int index = Integer.parseInt(indexField.getText().trim());
            String newData = updateField.getText();
            if (newData == null || newData.trim().isEmpty()) { showError("Enter new data."); return; }
            String oldRoot = tree.getRoot(); String oldData = tree.getBlock(index);
            tree.updateBlock(index, newData);
            saveBlocks(tree.getBlocksCopy()); refreshUI();
            outputArea.setText("DATA UPDATED AND SAVED\n\nBlock index: " + index + "\n\nOld data:\n" + oldData +
                    "\n\nNew data:\n" + newData + "\n\nOld root:\n" + oldRoot + "\n\nNew root:\n" + tree.getRoot() +
                    "\n\nTrusted baseline was NOT changed.");
            compareTrustedRoot(false);
            setStatus("Block updated and saved. Trusted baseline unchanged.", WARNING);
        } catch (NumberFormatException ex) { showError("Enter a valid block index."); }
        catch (IndexOutOfBoundsException ex) { showError("Invalid block index."); }
        catch (Exception ex) { showError("Could not save update: " + ex.getMessage()); }
    }

    private void verifySelectedBlock() {
        int index = selectedIndex(); if (index < 0) return;
        if (trustedRoot == null) {
            outputArea.setText("NO TRUSTED BASELINE\n\nEstablish a trusted root first. A proof checked only against the current root does not detect changes made since an earlier trusted state.");
            setStatus("Cannot verify against history: trusted baseline not established.", WARNING); return;
        }
        boolean valid = MerkleTree.verifyProof(tree.getBlock(index), tree.getProof(index), trustedRoot);
        outputArea.setText("VERIFICATION AGAINST PREVIOUSLY TRUSTED ROOT\n\nBlock index: " + index +
                "\nData: " + tree.getBlock(index) + "\n\nCurrent root:\n" + tree.getRoot() +
                "\n\nPreviously trusted root:\n" + trustedRoot + "\n\nResult: " + (valid ? "VALID — MATCHES TRUSTED BASELINE" : "INVALID — DATASET DOES NOT MATCH TRUSTED BASELINE") +
                "\n\nNote: the proof is constructed from the current dataset and checked against the saved root.");
        setStatus(valid ? "Selected block proof matches trusted baseline." : "Mismatch detected against trusted baseline!", valid ? SUCCESS : DANGER);
    }

    private void compareTrustedRoot(boolean showOutput) {
        if (trustedRoot == null) {
            baselineLabel.setText("NOT SET"); baselineLabel.setForeground(WARNING);
            if (showOutput) {
                outputArea.setText("NO TRUSTED BASELINE\n\nCurrent root:\n" + tree.getRoot() +
                        "\n\nNo trusted root has been saved yet. Use 'Establish / Update Trusted Root' after confirming the current data is correct.");
                setStatus("No trusted baseline. Integrity comparison unavailable.", WARNING);
            }
            return;
        }
        boolean matches = tree.getRoot().equalsIgnoreCase(trustedRoot);
        baselineLabel.setText(matches ? "MATCH" : "MISMATCH"); baselineLabel.setForeground(matches ? SUCCESS : DANGER);
        if (showOutput) {
            outputArea.setText("PERSISTENT TRUSTED-ROOT COMPARISON\n\nResult: " + (matches ? "MATCH — DATASET UNCHANGED" : "MISMATCH — CHANGE DETECTED") +
                    "\n\nCurrent computed root:\n" + tree.getRoot() + "\n\nPreviously trusted root:\n" + trustedRoot +
                    "\n\nBaseline created: " + trustedRootTimestamp + "\nBaseline block count: " + trustedRootBlockCount +
                    "\nCurrent block count: " + tree.size() + "\n\nStored baseline was not modified by this check.");
            setStatus(matches ? "Current data matches the persistent trusted root." : "CHANGE DETECTED: current root differs from trusted root.", matches ? SUCCESS : DANGER);
        }
    }

    private void generateProof() {
        int index = selectedIndex(); if (index < 0) return;
        List<ProofStep> proof = tree.getProof(index);
        StringBuilder out = new StringBuilder("MERKLE PROOF\n==============================\n\n");
        out.append("Block index: ").append(index).append("\nData: ").append(tree.getBlock(index)).append("\n\nCurrent root:\n").append(tree.getRoot());
        out.append("\n\nPreviously trusted root:\n").append(trustedRoot == null ? "NOT ESTABLISHED" : trustedRoot);
        out.append("\n\nPROOF STEPS\n------------------------------\n");
        for (int i = 0; i < proof.size(); i++) {
            ProofStep step = proof.get(i);
            out.append("Step ").append(i + 1).append(" | Sibling side: ").append(step.isLeft ? "LEFT" : "RIGHT")
                    .append("\nHash: ").append(step.siblingHash).append("\n\n");
        }
        if (trustedRoot != null) out.append("\nProof against trusted root: ").append(MerkleTree.verifyProof(tree.getBlock(index), proof, trustedRoot) ? "VALID" : "INVALID / BASELINE MISMATCH");
        outputArea.setText(out.toString()); setStatus("Merkle proof generated.", PRIMARY);
    }

    private void tamperDetection() {
        int index = selectedIndex(); if (index < 0) return;
        String tampered = JOptionPane.showInputDialog(this, "Enter modified/tampered data (this will NOT overwrite the saved block):", "Tamper Detection", JOptionPane.WARNING_MESSAGE);
        if (tampered == null || tampered.trim().isEmpty()) return;
        if (trustedRoot == null) {
            outputArea.setText("TAMPER TEST NOT CONCLUSIVE\n\nNo trusted root is saved. Establish a baseline from known-good data first, then repeat this test.");
            setStatus("Tamper test needs a previously trusted baseline.", WARNING); return;
        }
        boolean valid = MerkleTree.verifyProof(tampered, tree.getProof(index), trustedRoot);
        outputArea.setText("TAMPER DETECTION AGAINST PERSISTENT BASELINE\n\nBlock index: " + index +
                "\nOriginal saved data:\n" + tree.getBlock(index) + "\n\nTest data (not saved):\n" + tampered +
                "\n\nPreviously trusted root:\n" + trustedRoot + "\n\nResult: " + (valid ? "VALID" : "INVALID — TAMPERING / DATASET CHANGE DETECTED") +
                "\n\nStored data was not changed by this test. The current tree's sibling proof was checked against the previously trusted root.");
        setStatus(valid ? "Test data matched trusted baseline." : "Tampering / baseline mismatch detected.", valid ? WARNING : DANGER);
    }

    private void updateTrustedBaseline() {
        boolean first = trustedRoot == null;
        String action = first ? "ESTABLISH" : "REPLACE";
        String warning = first
                ? "This will mark the CURRENT dataset as the trusted reference. Continue only if you have confirmed the data is correct."
                : "The current root differs from or may equal the saved baseline. Replacing it means future checks will trust the CURRENT dataset instead of the previous one. Only do this after investigating any mismatch.";
        int choice = JOptionPane.showConfirmDialog(this, warning + "\n\nCurrent root:\n" + tree.getRoot() +
                "\n\nSaved root:\n" + (trustedRoot == null ? "(none)" : trustedRoot) +
                "\n\nThis action is explicit and will be recorded with a timestamp.",
                action + " TRUSTED ROOT", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
        if (choice != JOptionPane.YES_OPTION) { setStatus("Trusted baseline update cancelled.", MUTED); return; }
        String confirmation = JOptionPane.showInputDialog(this,
                "To confirm this baseline update, type exactly: " + action,
                "Confirm Trusted Root Update", JOptionPane.WARNING_MESSAGE);
        if (confirmation == null || !confirmation.trim().equals(action)) {
            setStatus("Trusted baseline update cancelled; saved root unchanged.", MUTED); return;
        }
        try {
            saveTrustedRoot(tree.getRoot(), tree.size());
            refreshUI();
            outputArea.setText("TRUSTED BASELINE " + (first ? "ESTABLISHED" : "UPDATED") + "\n\nRoot:\n" + trustedRoot +
                    "\n\nBlock count: " + trustedRootBlockCount + "\nCreated at: " + trustedRootTimestamp +
                    "\n\nThe baseline is now persistent across restarts. Keep a protected copy of this file separate from the data for stronger assurance.");
            setStatus("Trusted baseline saved explicitly.", SUCCESS);
        } catch (Exception ex) { showError("Could not save trusted baseline: " + ex.getMessage()); }
    }

    private int selectedIndex() {
        int row = dataTable.getSelectedRow();
        if (row < 0) { showError("Select a block from the table first."); return -1; }
        return (int) dataTable.getModel().getValueAt(dataTable.convertRowIndexToModel(row), 0);
    }

    private void showStartupIntegrityStatus() {
        if (trustedRoot == null) {
            compareTrustedRoot(false);
            outputArea.setText("WELCOME\n\nPersistent data loaded from:\n" + blocksFile +
                    "\n\nNo trusted root exists yet. Confirm that the current blocks are correct, then click 'Establish / Update Trusted Root'.");
            setStatus("Data loaded. No trusted baseline exists yet.", WARNING);
        } else {
            boolean matches = tree.getRoot().equalsIgnoreCase(trustedRoot);
            compareTrustedRoot(false);
            outputArea.setText("STARTUP INTEGRITY CHECK\n\nCurrent root:\n" + tree.getRoot() +
                    "\n\nSaved trusted root:\n" + trustedRoot + "\n\nResult: " + (matches ? "MATCH — saved data matches the previous baseline." : "MISMATCH — saved data differs from the previously trusted baseline!") +
                    "\n\nData file:\n" + blocksFile + "\nTrusted-root file:\n" + trustedRootFile +
                    "\n\nA mismatch does not update the baseline automatically.");
            setStatus(matches ? "Startup integrity check passed." : "STARTUP WARNING: data differs from trusted baseline.", matches ? SUCCESS : DANGER);
        }
    }

    private void refreshUI() {
        rootLabel.setText(shortenHash(tree.getRoot())); rootLabel.setToolTipText(tree.getRoot());
        blockCountLabel.setText(String.valueOf(tree.size())); heightLabel.setText(String.valueOf(tree.getHeight()));
        DefaultTableModel model = (DefaultTableModel) dataTable.getModel(); model.setRowCount(0);
        for (int i = 0; i < tree.size(); i++) model.addRow(new Object[]{i, tree.getBlock(i), MerkleTree.hashLeaf(tree.getBlock(i))});
        compareTrustedRoot(false);
    }

    // ----------------------------- UI helpers -----------------------------
    private String shortenHash(String hash) { return hash.length() <= 22 ? hash : hash.substring(0, 10) + "..." + hash.substring(hash.length() - 10); }
    private JLabel createSectionTitle(String text) {
        JLabel label = new JLabel(text); label.setForeground(TEXT); label.setFont(new Font("SansSerif", Font.BOLD, 15));
        label.setAlignmentX(Component.LEFT_ALIGNMENT); label.setBorder(new EmptyBorder(0, 0, 8, 0)); return label;
    }
    private JPanel createCard() {
        JPanel p = new JPanel(); p.setBackground(CARD); p.setBorder(new EmptyBorder(10, 12, 10, 12));
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS)); return p;
    }
    private JLabel cardTitle(String text) { JLabel l = new JLabel(text); l.setForeground(MUTED); l.setFont(new Font("SansSerif", Font.BOLD, 10)); return l; }
    private JLabel cardValue() { JLabel l = new JLabel(); l.setForeground(TEXT); l.setFont(new Font("SansSerif", Font.BOLD, 22)); return l; }
    private JButton createButton(String text, Color color) {
        JButton b = new JButton(text); b.setBackground(color); b.setForeground(Color.WHITE); b.setFocusPainted(false); b.setBorderPainted(false);
        b.setFont(new Font("SansSerif", Font.BOLD, 11)); b.setCursor(new Cursor(Cursor.HAND_CURSOR));
        b.setAlignmentX(Component.LEFT_ALIGNMENT); b.setMaximumSize(new Dimension(Integer.MAX_VALUE, 37)); b.setPreferredSize(new Dimension(300, 37)); return b;
    }
    private void styleTextField(JTextField field) {
        field.setBackground(CARD_LIGHT); field.setForeground(TEXT); field.setCaretColor(TEXT);
        field.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createLineBorder(CARD_LIGHT), new EmptyBorder(7, 8, 7, 8)));
        field.setMaximumSize(new Dimension(Integer.MAX_VALUE, 36));
    }
    private void styleTextArea(JTextArea area) {
        area.setBackground(CARD_LIGHT); area.setForeground(TEXT); area.setCaretColor(TEXT); area.setLineWrap(true); area.setWrapStyleWord(true);
        area.setBorder(new EmptyBorder(8, 8, 8, 8));
    }
    private void setStatus(String message, Color color) { if (statusLabel != null) { statusLabel.setText(message); statusLabel.setForeground(color); } }
    private void showError(String message) { JOptionPane.showMessageDialog(this, message, "Error", JOptionPane.ERROR_MESSAGE); setStatus(message, DANGER); }

    public static void main(String[] args) {
        try { UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName()); } catch (Exception ignored) { }
        SwingUtilities.invokeLater(() -> {
            try {
                DynamicMerkleTreeUI app = new DynamicMerkleTreeUI();
                app.setVisible(true);
            } catch (Exception e) {
                e.printStackTrace();
                JOptionPane.showMessageDialog(null, "Could not start application:\n" + e.getMessage(), "Startup Error", JOptionPane.ERROR_MESSAGE);
            }
        });
    }
}
