<?php
// === config ===
$db_host = "localhost";
$db_user = "root";
$db_pass = "";
$db_name = "mydb"; // <- ตั้งชื่อ database ของคุณเอง

// === start session ===
session_start();

// generate CSRF token ถ้ายังไม่มี
if (empty($_SESSION['csrf_token'])) {
  $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// connect DB
$mysqli = new mysqli($db_host, $db_user, $db_pass, $db_name);
if ($mysqli->connect_errno) {
  die("เชื่อมต่อฐานข้อมูลล้มเหลว: " . $mysqli->connect_error);
}
$mysqli->set_charset("utf8mb4");

// กัน XSS เวลาส่งค่ากลับ
function e($str){ return htmlspecialchars($str ?? "", ENT_QUOTES, "UTF-8"); }

$errors = [];
$success = "";

// === form process ===
if ($_SERVER["REQUEST_METHOD"] === "POST") {
  // check token
  if (empty($_POST["csrf_token"]) || !hash_equals($_SESSION['csrf_token'], $_POST["csrf_token"])) {
    $errors[] = "CSRF token ไม่ถูกต้อง";
  }

  // รับค่า
  $username  = trim($_POST["username"] ?? "");
  $password  = $_POST["password"] ?? "";
  $email     = trim($_POST["email"] ?? "");
  $full_name = trim($_POST["name"] ?? "");

  // validate
  if (!preg_match('/^[A-Za-z0-9_.]{3,30}$/', $username)) {
    $errors[] = "username ต้องมี 3–30 ตัวอักษร a-z0-9_.";
  }
  if (strlen($password) < 8) {
    $errors[] = "password ต้องยาวอย่างน้อย 8 ตัวอักษร";
  }
  if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    $errors[] = "email ไม่ถูกต้อง";
  }
  if ($full_name === "" || mb_strlen($full_name) > 100) {
    $errors[] = "กรุณากรอกชื่อ–นามสกุล (ไม่เกิน 100 ตัวอักษร)";
  }

  // check duplicate
  if (!$errors) {
    $stmt = $mysqli->prepare("SELECT 1 FROM users WHERE username=? OR email=? LIMIT 1");
    $stmt->bind_param("ss", $username, $email);
    $stmt->execute();
    $stmt->store_result();
    if ($stmt->num_rows > 0) {
      $errors[] = "Username หรือ Email ถูกใช้แล้ว";
    }
    $stmt->close();
  }

  // insert
  if (!$errors) {
    $password_hash = password_hash($password, PASSWORD_DEFAULT);
    $stmt = $mysqli->prepare("INSERT INTO users (username,email,password_hash,full_name) VALUES (?,?,?,?)");
    $stmt->bind_param("ssss", $username, $email, $password_hash, $full_name);
    if ($stmt->execute()) {
      $success = "✅ สมัครสมาชิกสำเร็จ! ล็อกอินได้เลย";
      $_SESSION['csrf_token'] = bin2hex(random_bytes(32)); // reset token
      $username = $email = $full_name = "";
    } else {
      $errors[] = "บันทึกไม่สำเร็จ: " . $mysqli->error;
    }
    $stmt->close();
  }
}
?>
<!doctype html>
<html lang="th">
<head>
<meta charset="utf-8">
<title>Register</title>
<style>
body{font-family:sans-serif;background:#f2f4f7;}
.container{max-width:400px;margin:50px auto;background:#fff;padding:20px;border-radius:12px;box-shadow:0 5px 20px rgba(0,0,0,.1);}
input,button{width:100%;padding:10px;margin:8px 0;border-radius:8px;border:1px solid #ccc;}
button{background:#3b82f6;color:#fff;font-weight:bold;border:none;cursor:pointer;}
.alert{padding:10px;margin-bottom:10px;border-radius:8px;font-size:14px;}
.error{background:#ffecec;color:#a40000;}
.success{background:#e6ffed;color:#0a7a28;}
</style>
</head>
<body>
<div class="container">
  <h2>สมัครสมาชิก</h2>

  <?php if ($errors): ?>
    <div class="alert error">
      <?php foreach ($errors as $m) echo "<div>".e($m)."</div>"; ?>
    </div>
  <?php endif; ?>

  <?php if ($success): ?>
    <div class="alert success"><?= e($success) ?></div>
  <?php endif; ?>

  <form method="post">
    <input type="hidden" name="csrf_token" value="<?= e($_SESSION['csrf_token']) ?>">
    <input type="text" name="username" placeholder="Username" value="<?= e($username ?? "") ?>" required>
    <input type="password" name="password" placeholder="Password" required>
    <input type="email" name="email" placeholder="Email" value="<?= e($email ?? "") ?>" required>
    <input type="text" name="name" placeholder="ชื่อ–นามสกุล" value="<?= e($full_name ?? "") ?>" required>
    <button type="submit">สมัครสมาชิก</button>
  </form>
</div>
</body>
</html>
