<?php
ini_set('display_errors', 1);
ini_set('display_startup_errors', 1);
error_reporting(E_ALL);

$servername = "localhost";
$username = "root";
$password = "";
$dbname = "0bdb-login_form"; 

$conn = new mysqli($servername, $username, $password, $dbname);

if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error);
}

if ($_SERVER["REQUEST_METHOD"] == "POST") {

    $regUsername = $_POST['username'] ?? '';
    $regFirstname = $_POST['first_name'] ?? '';
    $regLastmame = $_POST['last_name'] ?? '';
    $regMobile = $_POST['mobile_number'] ?? '';
    $regAddress = $_POST['address'] ?? '';
    $regEmail = $_POST['email'] ?? '';
    $regPassword = $_POST['password'] ?? '';
    $confirm_password = $_POST['confirm_password'] ?? '';

    if (empty($regUsername) || empty($regFirstname) || empty($regLastname) || empty($regMobile) || empty($regAddress) empty($regEmail) || empty($regPassword) || empty($confirm_password)) {
        die("Error: All fields are required.");
    }
    
    // Server-side password strength and match check
    if ($regPassword !== $confirm_password) {
        die("Error: Passwords do not match!");
    }

    $has_length = (strlen($regPassword) >= 8);
    $has_uppercase = preg_match('/[A-Z]/', $regPassword);
    $has_lowercase = preg_match('/[a-z]/', $regPassword);
    $has_number = preg_match('/[0-9]/', $regPassword);
    $has_special = preg_match('/[^A-Za-z0-9]/', $regPassword);

    $strength_score = $has_length + $has_uppercase + $has_lowercase + $has_number + $has_special;

    if ($strength_score < 3) {
        die("Error: Password is too weak. It must be at least 8 characters long and contain a mix of uppercase letters, lowercase letters, numbers, and special characters.");
    }
    
    // Check if the username or email already exists
    $stmt = $conn->prepare("SELECT id FROM login_tbl WHERE first_name = ? OR email = ?");
    $stmt->bind_param("ss", $regUsername, $regEmail);
    $stmt->execute();
    $stmt->store_result();

    if ($stmt->num_rows > 0) {
        $stmt->close();
        die("Error: Username or email already exists. Please choose another.");
    }
    $stmt->close();

    // Hash the password securely before saving
    $hashed_password = password_hash($regPassword, PASSWORD_DEFAULT);

    $stmt = $conn->prepare("INSERT INTO login_tbl (first_name, email, password) VALUES (?, ?, ?)");
    $stmt->bind_param("sss", $regUsername, $regEmail, $hashed_password);
    
    if ($stmt->execute()) {
        echo "Registration successful! You can now log in.";
    } else {
        echo "Error: " . $stmt->error;
    }

    $stmt->close();
}

$conn->close();
?>