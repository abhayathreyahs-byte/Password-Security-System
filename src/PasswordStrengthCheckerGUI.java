import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class PasswordStrengthCheckerGUI extends JFrame {

    // ===================== BACKEND =====================

    static class Analysis {
        boolean length8, upper, lower, digit, special;
        int score;
        String strength, lengthNote, repeatNote, patternNote;
        List<String> suggestions = new ArrayList<>();
    }

    static final SecureRandom random = new SecureRandom();

    static Analysis analyze(String password) {
        Analysis a = new Analysis();
        a.length8 = password.length() >= 8;

        for (char c : password.toCharArray()) {
            if (Character.isUpperCase(c)) a.upper = true;
            if (Character.isLowerCase(c)) a.lower = true;
            if (Character.isDigit(c)) a.digit = true;
            if (!Character.isLetterOrDigit(c)) a.special = true;
        }

        int score = 0;
        if (a.length8) score += 20;
        if (a.upper) score += 20;
        if (a.lower) score += 20;
        if (a.digit) score += 20;
        if (a.special) score += 20;

        // Length analysis
        if (password.length() < 8) {
            a.lengthNote = "Password is too short.";
            score = Math.min(score, 40);
        } else if (password.length() < 12) {
            a.lengthNote = "Password length is acceptable.";
        } else {
            a.lengthNote = "Good password length.";
            score = Math.min(100, score + 5);
        }

        // Consecutive repeated characters
        boolean repeated = false;
        for (int i = 1; i < password.length(); i++) {
            if (password.charAt(i) == password.charAt(i - 1)) {
                repeated = true;
                break;
            }
        }

        if (repeated) {
            a.repeatNote = "Warning: Consecutive repeated characters found.";
            score = Math.max(0, score - 10);
        } else {
            a.repeatNote = "No consecutive repeated characters found.";
        }

        // Common patterns
        String p = password.toLowerCase();
        if (p.contains("1234") || p.contains("abcd")
                || p.contains("password") || p.contains("qwerty")) {
            a.patternNote = "Warning: A common or predictable pattern was found.";
            score = Math.max(0, score - 20);
        } else {
            a.patternNote = "No common patterns detected.";
        }

        a.score = score;
        if (score < 40) a.strength = "WEAK";
        else if (score < 70) a.strength = "MODERATE";
        else if (score < 90) a.strength = "STRONG";
        else a.strength = "VERY STRONG";

        // Suggestions
        if (password.length() < 12)
            a.suggestions.add("Consider using at least 12 characters.");
        if (!a.upper) a.suggestions.add("Add an uppercase letter.");
        if (!a.lower) a.suggestions.add("Add a lowercase letter.");
        if (!a.digit) a.suggestions.add("Include a number.");
        if (!a.special) a.suggestions.add("Include a special character.");
        if (a.suggestions.isEmpty())
            a.suggestions.add("Basic character requirements are satisfied.");
        a.suggestions.add("Avoid predictable words and personal information.");

        return a;
    }

    // Generates a password containing all four character types.
    static String generatePassword(int length) {
        String upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        String lower = "abcdefghijklmnopqrstuvwxyz";
        String digits = "0123456789";
        String special = "!@#$%^&*";
        String all = upper + lower + digits + special;

        List<Character> chars = new ArrayList<>();
        chars.add(upper.charAt(random.nextInt(upper.length())));
        chars.add(lower.charAt(random.nextInt(lower.length())));
        chars.add(digits.charAt(random.nextInt(digits.length())));
        chars.add(special.charAt(random.nextInt(special.length())));

        for (int i = 4; i < length; i++) {
            chars.add(all.charAt(random.nextInt(all.length())));
        }

        Collections.shuffle(chars, random);
        StringBuilder result = new StringBuilder();
        for (char c : chars) result.append(c);
        return result.toString();
    }

    // ===================== FRONTEND =====================

    static final Color GREEN = new Color(34, 139, 34);
    static final Color RED = new Color(200, 40, 40);
    static final Color ORANGE = new Color(235, 140, 20);
    static final Color BLUE = new Color(30, 110, 200);
    static final Color DARK_GREEN = new Color(0, 110, 60);

    static class StrengthBar extends JComponent {
        private int value = 0;
        private Color color = Color.GRAY;

        StrengthBar() {
            setPreferredSize(new Dimension(100, 22));
        }

        void set(int value, Color color) {
            this.value = Math.max(0, Math.min(100, value));
            this.color = color;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING,
                    RenderingHints.VALUE_ANTIALIAS_ON);

            int w = getWidth();
            int h = getHeight();
            g2.setColor(new Color(225, 225, 225));
            g2.fillRoundRect(0, 0, w, h, h, h);

            if (value > 0) {
                g2.setColor(color);
                int fillWidth = w * value / 100;
                g2.fillRoundRect(0, 0, fillWidth, h, h, h);
            }
            g2.dispose();
        }
    }

    private final JPasswordField passwordField = new JPasswordField();
    private final JCheckBox showBox = new JCheckBox("Show");
    private final JLabel[] checkLabels = new JLabel[5];
    private final String[] checkNames = {
            "Minimum 8 characters", "Uppercase letter", "Lowercase letter",
            "Contains a number", "Special character"
    };

    private final StrengthBar bar = new StrengthBar();
    private final JLabel scoreLabel = new JLabel("Security Score: -/100");
    private final JLabel strengthLabel = new JLabel("Password Strength: -");
    private final JTextArea details = new JTextArea();
    private final JSpinner lengthSpinner =
            new JSpinner(new SpinnerNumberModel(16, 12, 32, 1));
    private final JTextField generatedField = new JTextField();
    private JTabbedPane tabs;

    public PasswordStrengthCheckerGUI() {
        super("Password Security System");
        setDefaultCloseOperation(EXIT_ON_CLOSE);

        JLabel header = new JLabel("PASSWORD SECURITY SYSTEM", SwingConstants.CENTER);
        header.setFont(new Font("SansSerif", Font.BOLD, 22));
        header.setForeground(Color.WHITE);
        header.setOpaque(true);
        header.setBackground(new Color(30, 50, 90));
        header.setBorder(new EmptyBorder(14, 10, 14, 10));

        tabs = new JTabbedPane();
        tabs.addTab("Check Password", buildCheckerPanel());
        tabs.addTab("Generate Password", buildGeneratorPanel());
        tabs.addTab("Security Tips", buildTipsPanel());

        JButton exit = new JButton("Exit");
        exit.addActionListener(e -> dispose());

        JPanel south = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        south.add(exit);

        setLayout(new BorderLayout());
        add(header, BorderLayout.NORTH);
        add(tabs, BorderLayout.CENTER);
        add(south, BorderLayout.SOUTH);

        setSize(620, 640);
        setLocationRelativeTo(null);
        updateAnalysis();
    }

    private JPanel buildCheckerPanel() {
        JPanel panel = new JPanel();
        panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));
        panel.setBorder(new EmptyBorder(15, 18, 15, 18));

        JLabel prompt = new JLabel("Enter password to analyse:");
        prompt.setFont(new Font("SansSerif", Font.BOLD, 14));
        prompt.setAlignmentX(Component.LEFT_ALIGNMENT);

        passwordField.setFont(new Font("Monospaced", Font.PLAIN, 16));
        passwordField.setEchoChar('\u2022');

        showBox.addActionListener(e ->
                passwordField.setEchoChar(showBox.isSelected() ? (char) 0 : '\u2022'));

        JPanel inputRow = new JPanel(new BorderLayout(8, 0));
        inputRow.add(passwordField, BorderLayout.CENTER);
        inputRow.add(showBox, BorderLayout.EAST);
        inputRow.setAlignmentX(Component.LEFT_ALIGNMENT);
        inputRow.setMaximumSize(new Dimension(Integer.MAX_VALUE, 36));

        passwordField.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { updateAnalysis(); }
            public void removeUpdate(DocumentEvent e) { updateAnalysis(); }
            public void changedUpdate(DocumentEvent e) { updateAnalysis(); }
        });

        JPanel checks = new JPanel(new GridLayout(0, 1, 0, 3));
        checks.setBorder(BorderFactory.createTitledBorder("Password Report"));
        checks.setAlignmentX(Component.LEFT_ALIGNMENT);

        for (int i = 0; i < checkLabels.length; i++) {
            checkLabels[i] = new JLabel();
            checkLabels[i].setFont(new Font("Monospaced", Font.BOLD, 13));
            checks.add(checkLabels[i]);
        }

        scoreLabel.setFont(new Font("SansSerif", Font.BOLD, 15));
        strengthLabel.setFont(new Font("SansSerif", Font.BOLD, 18));
        scoreLabel.setAlignmentX(Component.LEFT_ALIGNMENT);
        strengthLabel.setAlignmentX(Component.LEFT_ALIGNMENT);
        bar.setAlignmentX(Component.LEFT_ALIGNMENT);
        bar.setMaximumSize(new Dimension(Integer.MAX_VALUE, 22));

        details.setEditable(false);
        details.setLineWrap(true);
        details.setWrapStyleWord(true);
        details.setFont(new Font("SansSerif", Font.PLAIN, 13));

        JScrollPane scroll = new JScrollPane(details);
        scroll.setBorder(BorderFactory.createTitledBorder(
                "Analysis & Improvement Suggestions"));
        scroll.setAlignmentX(Component.LEFT_ALIGNMENT);

        panel.add(prompt);
        panel.add(Box.createVerticalStrut(6));
        panel.add(inputRow);
        panel.add(Box.createVerticalStrut(12));
        panel.add(checks);
        panel.add(Box.createVerticalStrut(12));
        panel.add(bar);
        panel.add(Box.createVerticalStrut(8));
        panel.add(scoreLabel);
        panel.add(strengthLabel);
        panel.add(Box.createVerticalStrut(8));
        panel.add(scroll);

        return panel;
    }

    private void updateAnalysis() {
        String pw = new String(passwordField.getPassword());

        if (pw.isEmpty()) {
            for (int i = 0; i < checkLabels.length; i++) {
                checkLabels[i].setText("[    ] " + checkNames[i]);
                checkLabels[i].setForeground(Color.GRAY);
            }
            bar.set(0, Color.GRAY);
            scoreLabel.setText("Security Score: -/100");
            strengthLabel.setText("Password Strength: -");
            strengthLabel.setForeground(Color.GRAY);
            details.setText("Type a password above to see its analysis.\n"
                    + "(Password cannot be empty.)");
            return;
        }

        Analysis a = analyze(pw);
        boolean[] results = {a.length8, a.upper, a.lower, a.digit, a.special};

        for (int i = 0; i < results.length; i++) {
            checkLabels[i].setText(
                    (results[i] ? "[PASS] " : "[FAIL] ") + checkNames[i]);
            checkLabels[i].setForeground(results[i] ? GREEN : RED);
        }

        Color c;
        switch (a.strength) {
            case "WEAK": c = RED; break;
            case "MODERATE": c = ORANGE; break;
            case "STRONG": c = BLUE; break;
            default: c = DARK_GREEN;
        }

        bar.set(a.score, c);
        scoreLabel.setText("Security Score: " + a.score + "/100");
        strengthLabel.setText("Password Strength: " + a.strength);
        strengthLabel.setForeground(c);

        StringBuilder sb = new StringBuilder();
        sb.append("Length Analysis:\n  ").append(a.lengthNote).append("\n\n");
        sb.append(a.repeatNote).append("\n");
        sb.append(a.patternNote).append("\n\n");
        sb.append("Improvement Suggestions:\n");
        for (String s : a.suggestions) sb.append("  - ").append(s).append("\n");

        details.setText(sb.toString());
        details.setCaretPosition(0);
    }

    private JPanel buildGeneratorPanel() {
        JPanel panel = new JPanel();
        panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));
        panel.setBorder(new EmptyBorder(20, 20, 20, 20));

        JLabel lbl = new JLabel("Desired password length (12-32):");
        lbl.setFont(new Font("SansSerif", Font.BOLD, 14));
        lbl.setAlignmentX(Component.LEFT_ALIGNMENT);

        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        lengthSpinner.setPreferredSize(new Dimension(80, 28));
        row.add(lengthSpinner);
        row.setAlignmentX(Component.LEFT_ALIGNMENT);
        row.setMaximumSize(new Dimension(Integer.MAX_VALUE, 32));

        JButton generate = new JButton("Generate Password");
        JButton copy = new JButton("Copy");
        JButton check = new JButton("Check Strength");

        generatedField.setEditable(false);
        generatedField.setFont(new Font("Monospaced", Font.BOLD, 18));
        generatedField.setAlignmentX(Component.LEFT_ALIGNMENT);
        generatedField.setMaximumSize(new Dimension(Integer.MAX_VALUE, 40));

        generate.addActionListener(e -> generatedField.setText(
                generatePassword((Integer) lengthSpinner.getValue())));

        copy.addActionListener(e -> {
            if (!generatedField.getText().isEmpty()) {
                Toolkit.getDefaultToolkit().getSystemClipboard().setContents(
                        new StringSelection(generatedField.getText()), null);
                JOptionPane.showMessageDialog(this, "Password copied to clipboard.");
            }
        });

        check.addActionListener(e -> {
            if (!generatedField.getText().isEmpty()) {
                passwordField.setText(generatedField.getText());
                tabs.setSelectedIndex(0);
            }
        });

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        buttons.add(generate);
        buttons.add(copy);
        buttons.add(check);
        buttons.setAlignmentX(Component.LEFT_ALIGNMENT);

        JLabel note = new JLabel("Store it securely and do not share it.");
        note.setForeground(Color.DARK_GRAY);
        note.setAlignmentX(Component.LEFT_ALIGNMENT);

        panel.add(lbl);
        panel.add(Box.createVerticalStrut(8));
        panel.add(row);
        panel.add(Box.createVerticalStrut(14));
        panel.add(buttons);
        panel.add(Box.createVerticalStrut(16));
        panel.add(generatedField);
        panel.add(Box.createVerticalStrut(8));
        panel.add(note);
        panel.add(Box.createVerticalGlue());

        return panel;
    }

    private JPanel buildTipsPanel() {
        JTextArea tips = new JTextArea(
                "1. Use long and unique passwords.\n\n"
                + "2. Avoid names and birth dates.\n\n"
                + "3. Do not reuse passwords.\n\n"
                + "4. Avoid predictable sequences.\n\n"
                + "5. Use a password manager.\n\n"
                + "6. Enable two-factor authentication.\n\n"
                + "7. Never share passwords with others.");

        tips.setEditable(false);
        tips.setFont(new Font("SansSerif", Font.PLAIN, 16));
        tips.setBorder(new EmptyBorder(20, 25, 20, 25));
        tips.setOpaque(false);

        JPanel panel = new JPanel(new BorderLayout());
        panel.add(tips, BorderLayout.CENTER);
        return panel;
    }

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(
                    UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {
            // Use the default look and feel.
        }

        SwingUtilities.invokeLater(() ->
                new PasswordStrengthCheckerGUI().setVisible(true));
    }
}