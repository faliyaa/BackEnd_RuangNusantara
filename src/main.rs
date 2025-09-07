use actix_cors::Cors;
use actix_web::{App, HttpRequest, HttpResponse, HttpServer, Responder, web};
use bcrypt::{DEFAULT_COST, hash, verify};
use chrono::{Duration, Utc};
use dotenv::dotenv;
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Message, SmtpTransport, Transport};
use rand::distributions::Uniform;
use rand::{Rng, thread_rng};
use serde::{Deserialize, Serialize};
use tokio_postgres::{Client, Error, NoTls};
use uuid::Uuid;

/* =================== DB =================== */

async fn connect_to_db() -> Result<Client, Error> {
    // pakai .env
    let db_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "host=localhost user=postgres password=postgres dbname=postgres".to_string()
    });

    let (client, connection) = tokio_postgres::connect(&db_url, NoTls).await?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            eprintln!("connection error: {}", e);
        }
    });
    Ok(client)
}

/* =================== Email =================== */

async fn send_email(
    email: &str,
    subject: &str,
    body: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let smtp_host = std::env::var("SMTP_HOST")?;
    // Untuk starttls_relay, port default 587 (boleh diabaikan)
    let smtp_user = std::env::var("SMTP_USER")?;
    let smtp_pass = std::env::var("SMTP_PASS")?;

    let email_msg = Message::builder()
        .from(Mailbox::new(None, smtp_user.parse()?))
        .to(Mailbox::new(None, email.parse()?))
        .subject(subject)
        .body(body.to_string())?;

    let creds = Credentials::new(smtp_user, smtp_pass);

    // ENFORCE STARTTLS di 587
    let mailer = SmtpTransport::starttls_relay(&smtp_host)?
        .credentials(creds)
        .build();

    mailer.send(&email_msg)?;
    Ok(())
}

/* =================== DTO / Models =================== */

#[derive(Serialize)]
struct ApiOk<'a> {
    message: &'a str,
}

#[derive(Serialize, Deserialize)]
struct GetUser {
    id: Option<i32>,
    username: String,
    email: String,
    status: Option<String>,
    is_verified: bool,
    role: Option<String>,
    security_question: Option<String>,
    security_answer: Option<String>,
    password: Option<String>,
}

#[derive(Deserialize)]
struct InsertUser {
    username: String,
    email: String,
    password: String,
    security_question: String,
    security_answer: String,
}

#[derive(Deserialize)]
struct ForgotPasswordRequest {
    email: String,
    security_question: String,
    security_answer: String,
    password: String, // password baru
}

#[derive(Deserialize)]
struct PatchUser {
    username: Option<String>,
    email: Option<String>,
    password: Option<String>,
}

#[derive(Deserialize)]
struct VerifyOtp {
    email: String,
    otp: String,
}

#[derive(Deserialize)]
struct LoginRequest {
    // bisa email atau username
    login: String,
    password: String,
}

#[derive(Serialize)]
struct LoginResponse {
    token: String,
    user_id: i32,
    username: String,
    email: String,
}

#[derive(Serialize, Deserialize)]
struct Article {
    id: Option<i32>,
    title: String,
    author: String,
    date: Option<chrono::NaiveDateTime>,
    description: String,
    category: String,
    status: String,
    image: Option<String>,
    content: String,
    conclusion: Option<String>,
    views: Option<i32>,
}

#[derive(Deserialize)]
struct CreateArticle {
    title: String,
    author: String,
    description: String,
    category: String, // "Permainan Tradisional" | "Seni & Musik" | ...
    status: String,   // "draft" | "published"
    image: Option<String>,
    content: String, // HTML dari Quill
    conclusion: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PatchArticle {
    title: Option<String>,
    author: Option<String>,
    description: Option<String>,
    category: Option<String>,
    status: Option<String>,
    image: Option<String>,
    content: Option<String>,
    conclusion: Option<String>,
    // date: Option<chrono::NaiveDateTime>,
}

#[derive(Deserialize)]
struct UpdateArticleFull {
    title: String,
    author: String,
    description: String,
    category: String,
    status: String,
    image: Option<String>,
    content: String,
    conclusion: Option<String>,
}

/* =================== Utils =================== */

fn generate_otp_6() -> String {
    let mut rng = thread_rng();
    let range = Uniform::from(0..10);
    (0..6).map(|_| rng.sample(&range).to_string()).collect()
}

/* =================== Handlers: Users Basic =================== */

// ===== GET /users/data =====
async fn get_users() -> impl Responder {
    let client = match connect_to_db().await {
        Ok(c) => c,
        Err(e) => return HttpResponse::InternalServerError().body(format!("db error: {e}")),
    };

    let rows = match client
        .query(
            "SELECT id, username, email, status, is_verified, role, security_question, security_answer, password
             FROM users
             ORDER BY id ASC",
            &[],
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return HttpResponse::InternalServerError().body(format!("query error: {e}")),
    };

    let users: Vec<GetUser> = rows
        .into_iter()
        .map(|row| GetUser {
            id: Some(row.get("id")),
            username: row.get("username"),
            email: row.get("email"),
            status: row.get("status"),
            is_verified: row.get("is_verified"),
            role: row.get("role"),
            security_question: row.get("security_question"),
            security_answer: row.get("security_answer"),
            password: row.get("password"),
        })
        .collect();

    HttpResponse::Ok().json(users)
}

// ===== GET /users/edit/{id} (prefill EditUsers) =====
async fn get_user_by_id(id: web::Path<i32>) -> impl Responder {
    let client = match connect_to_db().await {
        Ok(c) => c,
        Err(e) => return HttpResponse::InternalServerError().body(format!("db error: {e}")),
    };

    let row = client
        .query_opt(
            "SELECT id, username, email, status, is_verified, role, security_question, security_answer, password
             FROM users WHERE id = $1",
            &[&id.into_inner()],
        )
        .await;

    match row {
        Ok(Some(r)) => {
            let user = GetUser {
                id: Some(r.get("id")),
                username: r.get("username"),
                email: r.get("email"),
                status: r.get("status"),
                is_verified: r.get("is_verified"),
                role: r.get("role"),
                security_question: r.get("security_question"),
                security_answer: r.get("security_answer"),
                password: r.get("password"),
            };
            HttpResponse::Ok().json(user)
        }
        Ok(None) => HttpResponse::NotFound().body("User not found"),
        Err(e) => HttpResponse::InternalServerError().body(format!("query error: {e}")),
    }
}

/* =================== Handlers: Update Role =================== */

#[derive(Deserialize)]
struct UpdateRole {
    role: String,
}

async fn update_role(id: web::Path<i32>, payload: web::Json<UpdateRole>) -> impl Responder {
    let client = match connect_to_db().await {
        Ok(c) => c,
        Err(e) => return HttpResponse::InternalServerError().body(format!("db error: {e}")),
    };

    let res = client
        .execute(
            "UPDATE users SET role = $1, updated_at = NOW() WHERE id = $2",
            &[&payload.role, &id.into_inner()],
        )
        .await;

    match res {
        Ok(aff) if aff > 0 => HttpResponse::Ok().json(ApiOk {
            message: "Role updated",
        }),
        Ok(_) => HttpResponse::NotFound().body("User not found"),
        Err(e) => HttpResponse::InternalServerError().body(format!("update error: {e}")),
    }
}

/* =================== Handlers: Register + OTP =================== */

async fn insert_user(new_user: web::Json<InsertUser>) -> impl Responder {
    let client = match connect_to_db().await {
        Ok(c) => c,
        Err(e) => return HttpResponse::InternalServerError().body(format!("db error: {e}")),
    };

    // cek email unik
    if let Ok(row) = client
        .query_one(
            "SELECT COUNT(*) FROM users WHERE email = $1",
            &[&new_user.email],
        )
        .await
    {
        let cnt: i64 = row.get(0);
        if cnt > 0 {
            return HttpResponse::BadRequest().body("Email sudah terdaftar");
        }
    }

    // hash password
    let hashed_password = match hash(&new_user.password, DEFAULT_COST) {
        Ok(h) => h,
        Err(e) => return HttpResponse::InternalServerError().body(format!("hash error: {e}")),
    };

    // normalisasi jawaban
    let answer_norm = new_user.security_answer.trim().to_lowercase();

    // generate otp
    let otp = generate_otp_6();
    let expires = (Utc::now() + Duration::minutes(10)).naive_utc();

    // insert user
    let result = client
        .execute(
            "INSERT INTO users (
        username, email, password, security_question, security_answer,
        otp, otp_expires_at, is_verified, status, role, created_at, updated_at
    )
    VALUES ($1,$2,$3,$4,$5,$6,$7,FALSE,'offline','user',NOW(),NOW())",
            &[
                &new_user.username,
                &new_user.email,
                &hashed_password,
                &new_user.security_question,
                &answer_norm,
                &otp,
                &expires,
            ],
        )
        .await;

    match result {
        Ok(_) => {
            let subject = "Your OTP Code";
            let body = format!("Kode verifikasi kamu: {}", otp);
            if let Err(e) = send_email(&new_user.email, subject, &body).await {
                eprintln!("send email error: {e}");
            }
            HttpResponse::Ok().json("User registered, OTP sent")
        }
        Err(e) => HttpResponse::InternalServerError().body(format!("insert error: {e}")),
    }
}

/* =================== Handlers: Forgot Password =================== */

async fn forgot_password(req: web::Json<ForgotPasswordRequest>) -> impl Responder {
    let client = match connect_to_db().await {
        Ok(client) => client,
        Err(e) => {
            eprintln!("Failed to connect to database: {}", e);
            return HttpResponse::InternalServerError().json("Failed to connect to database");
        }
    };

    // hash password baru
    let hashed_password = match hash(&req.password, DEFAULT_COST) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Failed to hash password: {}", e);
            return HttpResponse::InternalServerError().json("Error hashing password");
        }
    };

    // normalisasi jawaban input
    let answer_norm = req.security_answer.trim().to_lowercase();

    // update jika cocok
    let result = client
        .execute(
            "UPDATE users SET password = $1, updated_at = NOW()
         WHERE email = $2 AND security_question = $3 AND security_answer = $4",
            &[
                &hashed_password,
                &req.email,
                &req.security_question,
                &answer_norm,
            ],
        )
        .await;

    match result {
        Ok(rows_affected) if rows_affected > 0 => {
            HttpResponse::Ok().json("Password updated successfully")
        }
        Ok(_) => HttpResponse::NotFound().json("Email / security Q&A tidak cocok"),
        Err(e) => {
            eprintln!("Error updating password: {}", e);
            HttpResponse::InternalServerError().json("Error updating password")
        }
    }
}

#[derive(Deserialize)]
struct OtpRequest {
    otp: String,
}

// opsional: dapatkan email dari otp (seperti project lama)
async fn get_email_by_otp(otp_req: web::Json<OtpRequest>) -> impl Responder {
    let client = match connect_to_db().await {
        Ok(c) => c,
        Err(e) => return HttpResponse::InternalServerError().body(format!("db error: {e}")),
    };

    let result = client
        .query_one("SELECT email FROM users WHERE otp = $1", &[&otp_req.otp])
        .await;
    match result {
        Ok(row) => {
            let email: String = row.get(0);
            HttpResponse::Ok().json(email)
        }
        Err(e) => HttpResponse::InternalServerError().body(format!("query error: {e}")),
    }
}

async fn verify_otp(payload: web::Json<VerifyOtp>) -> impl Responder {
    let client = match connect_to_db().await {
        Ok(c) => c,
        Err(e) => return HttpResponse::InternalServerError().body(format!("db error: {e}")),
    };

    // ambil otp & expiry
    let row = client
        .query_opt(
            "SELECT id, otp, otp_expires_at FROM users WHERE email = $1",
            &[&payload.email],
        )
        .await;

    let row = match row {
        Ok(Some(r)) => r,
        Ok(None) => return HttpResponse::NotFound().body("Email not found"),
        Err(e) => return HttpResponse::InternalServerError().body(format!("query error: {e}")),
    };

    let id: i32 = row.get("id");
    let saved_otp: Option<String> = row.get("otp");
    let exp: Option<chrono::NaiveDateTime> = row.get("otp_expires_at");

    if saved_otp.as_deref() != Some(&payload.otp) {
        return HttpResponse::BadRequest().body("Invalid OTP");
    }
    if let Some(expires_at) = exp {
        if Utc::now().naive_utc() > expires_at {
            return HttpResponse::BadRequest().body("OTP expired");
        }
    } else {
        return HttpResponse::BadRequest().body("No active OTP");
    }

    // set verified, kosongkan otp
    let res = client
        .execute(
            "UPDATE users
         SET is_verified = TRUE, otp = NULL, otp_expires_at = NULL, updated_at = NOW()
         WHERE id = $1",
            &[&id],
        )
        .await;

    match res {
        Ok(aff) if aff > 0 => HttpResponse::Ok().json(ApiOk {
            message: "OTP verified",
        }),
        Ok(_) => HttpResponse::NotFound().body("User not found"),
        Err(e) => HttpResponse::InternalServerError().body(format!("update error: {e}")),
    }
}

/* =================== Handlers: Login & Logout =================== */

async fn login_user(login_info: web::Json<LoginRequest>) -> impl Responder {
    let client = match connect_to_db().await {
        Ok(c) => c,
        Err(e) => return HttpResponse::InternalServerError().body(format!("db error: {e}")),
    };

    // coba treat sebagai email dulu
    let try_email = client
        .query_opt(
            "SELECT id, username, email, password, is_verified FROM users WHERE email = $1",
            &[&login_info.login],
        )
        .await;

    let row = match try_email {
        Ok(Some(r)) => r,
        Ok(None) => {
            // cek sebagai username
            match client
                .query_opt(
                    "SELECT id, username, email, password, is_verified FROM users WHERE username = $1",
                    &[&login_info.login],
                )
                .await
            {
                Ok(Some(r2)) => r2,
                Ok(None) => return HttpResponse::Unauthorized().body("Invalid credentials"),
                Err(e2) => return HttpResponse::InternalServerError().body(format!("query error: {e2}")),
            }
        }
        Err(e) => return HttpResponse::InternalServerError().body(format!("query error: {e}")),
    };

    let id: i32 = row.get("id");
    let username: String = row.get("username");
    let email: String = row.get("email");
    let hashed: String = row.get("password");
    let is_verified: bool = row.get("is_verified");

    if !verify(&login_info.password, &hashed).unwrap_or(false) {
        return HttpResponse::Unauthorized().body("Invalid credentials");
    }
    if !is_verified {
        return HttpResponse::Forbidden().body("Email not verified");
    }

    let token = Uuid::new_v4().to_string();
    let upd = client
        .execute(
            "UPDATE users SET token = $1, status = 'online', updated_at = NOW() WHERE id = $2",
            &[&token, &id],
        )
        .await;

    match upd {
        Ok(_) => HttpResponse::Ok().json(LoginResponse {
            token,
            user_id: id,
            username,
            email,
        }),
        Err(e) => HttpResponse::InternalServerError().body(format!("update error: {e}")),
    }
}

async fn logout(req: HttpRequest) -> impl Responder {
    let token = match req
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
    {
        Some(t) => t.trim_start_matches("Bearer ").to_string(),
        None => return HttpResponse::Unauthorized().body("No token"),
    };

    let client = match connect_to_db().await {
        Ok(c) => c,
        Err(e) => return HttpResponse::InternalServerError().body(format!("db error: {e}")),
    };

    let res = client
        .execute("UPDATE users SET token = NULL, status = 'offline', updated_at = NOW() WHERE token = $1", &[&token])
        .await;

    match res {
        Ok(aff) if aff > 0 => HttpResponse::Ok().json(ApiOk {
            message: "Logout success",
        }),
        Ok(_) => HttpResponse::Unauthorized().body("Invalid token"),
        Err(e) => HttpResponse::InternalServerError().body(format!("update error: {e}")),
    }
}

/* =================== Handlers: Update/Patch/Delete =================== */

#[derive(Deserialize)]
struct UpdateUserAdmin {
    username: String,
    role: String,
}

async fn update_user_admin(
    id: web::Path<i32>,
    payload: web::Json<UpdateUserAdmin>,
) -> impl Responder {
    let client = match connect_to_db().await {
        Ok(c) => c,
        Err(e) => return HttpResponse::InternalServerError().body(format!("db error: {e}")),
    };

    let res = client
        .execute(
            "UPDATE users SET username = $1, role = $2, updated_at = NOW() WHERE id = $3",
            &[&payload.username, &payload.role, &id.into_inner()],
        )
        .await;

    match res {
        Ok(aff) if aff > 0 => HttpResponse::Ok().json(ApiOk {
            message: "User updated",
        }),
        Ok(_) => HttpResponse::NotFound().body("User not found"),
        Err(e) => HttpResponse::InternalServerError().body(format!("update error: {e}")),
    }
}

async fn patch_user(id: web::Path<i32>, user: web::Json<PatchUser>) -> impl Responder {
    let client = match connect_to_db().await {
        Ok(c) => c,
        Err(e) => return HttpResponse::InternalServerError().body(format!("db error: {e}")),
    };

    // siapkan update dinamis sederhana via COALESCE
    let res = client
        .execute(
            "UPDATE users SET 
                username = COALESCE($1, username),
                email    = COALESCE($2, email),
                password = COALESCE($3, password),
                updated_at = NOW()
            WHERE id = $4",
            &[
                &user.username,
                &user.email,
                &user.password,
                &id.into_inner(),
            ],
        )
        .await;

    match res {
        Ok(_) => HttpResponse::Ok().json(ApiOk {
            message: "User patched",
        }),
        Err(e) => HttpResponse::InternalServerError().body(format!("patch error: {e}")),
    }
}

async fn delete_user(id: web::Path<i32>) -> impl Responder {
    let client = match connect_to_db().await {
        Ok(c) => c,
        Err(e) => return HttpResponse::InternalServerError().body(format!("db error: {e}")),
    };

    let res = client
        .execute("DELETE FROM users WHERE id = $1", &[&id.into_inner()])
        .await;
    match res {
        Ok(aff) if aff > 0 => HttpResponse::Ok().json(ApiOk {
            message: "User deleted",
        }),
        Ok(_) => HttpResponse::NotFound().body("User not found"),
        Err(e) => HttpResponse::InternalServerError().body(format!("delete error: {e}")),
    }
}

// ===== CREATE =====
async fn create_article(payload: web::Json<CreateArticle>) -> impl Responder {
    let client = match connect_to_db().await {
        Ok(c) => c,
        Err(e) => return HttpResponse::InternalServerError().body(format!("db error: {e}")),
    };

    // Validasi ringan status & kategori (opsional)
    let status_ok = matches!(payload.status.as_str(), "draft" | "published");
    if !status_ok {
        return HttpResponse::BadRequest().body("status must be 'draft' or 'published'");
    }

    // Insert + RETURNING id
    let row = client.query_one(
        "INSERT INTO articles (title, author, date, description, category, status, image, content, conclusion, views, created_at, updated_at)
         VALUES ($1,$2,NOW(),$3,$4,$5,$6,$7,$8,0,NOW(),NOW())
         RETURNING id",
        &[
            &payload.title,
            &payload.author,
            &payload.description,
            &payload.category,
            &payload.status,
            &payload.image,
            &payload.content,
            &payload.conclusion,
        ],
    ).await;

    match row {
        Ok(r) => {
            let id: i32 = r.get("id");
            HttpResponse::Ok().json(serde_json::json!({ "message": "Article created", "id": id }))
        }
        Err(e) => HttpResponse::InternalServerError().body(format!("insert error: {e}")),
    }
}

// ===== READ ALL =====
async fn get_articles() -> impl Responder {
    let client = connect_to_db().await.unwrap();

    let rows = client
        .query("SELECT * FROM articles ORDER BY created_at DESC", &[])
        .await
        .unwrap();

    let articles: Vec<Article> = rows
        .into_iter()
        .map(|row| Article {
            id: Some(row.get("id")),
            title: row.get("title"),
            author: row.get("author"),
            date: row.get("date"),
            description: row.get("description"),
            category: row.get("category"),
            status: row.get("status"),
            image: row.get("image"),
            content: row.get("content"),
            conclusion: row.get("conclusion"),
            views: row.get("views"),
        })
        .collect();

    HttpResponse::Ok().json(articles)
}

// ===== READ ONE =====
async fn get_article_by_id(id: web::Path<i32>) -> impl Responder {
    let client = connect_to_db().await.unwrap();

    let row = client
        .query_opt("SELECT * FROM articles WHERE id=$1", &[&id.into_inner()])
        .await
        .unwrap();

    match row {
        Some(r) => {
            let article = Article {
                id: Some(r.get("id")),
                title: r.get("title"),
                author: r.get("author"),
                date: r.get("date"),
                description: r.get("description"),
                category: r.get("category"),
                status: r.get("status"),
                image: r.get("image"),
                content: r.get("content"),
                conclusion: r.get("conclusion"),
                views: r.get("views"),
            };
            HttpResponse::Ok().json(article)
        }
        None => HttpResponse::NotFound().body("Article not found"),
    }
}

// ===== UPDATE =====
async fn update_article(
    id: web::Path<i32>,
    payload: web::Json<UpdateArticleFull>,
) -> impl Responder {
    let client = match connect_to_db().await {
        Ok(c) => c,
        Err(e) => return HttpResponse::InternalServerError().body(format!("db error: {e}")),
    };

    let res = client
        .execute(
            "UPDATE articles SET
           title=$1, author=$2, description=$3, category=$4, status=$5,
           image=$6, content=$7, conclusion=$8, updated_at=NOW()
         WHERE id=$9",
            &[
                &payload.title,
                &payload.author,
                &payload.description,
                &payload.category,
                &payload.status,
                &payload.image,
                &payload.content,
                &payload.conclusion,
                &id.into_inner(),
            ],
        )
        .await;

    match res {
        Ok(aff) if aff > 0 => HttpResponse::Ok().json("Article updated"),
        Ok(_) => HttpResponse::NotFound().body("Article not found"),
        Err(e) => HttpResponse::InternalServerError().body(format!("update error: {e}")),
    }
}

// ===== PATCH =====

async fn patch_article(id: web::Path<i32>, payload: web::Json<PatchArticle>) -> impl Responder {
    let client = match connect_to_db().await {
        Ok(c) => c,
        Err(e) => return HttpResponse::InternalServerError().body(format!("db error: {e}")),
    };

    let res = client
        .execute(
            "UPDATE articles SET
            title       = COALESCE($1, title),
            author      = COALESCE($2, author),
            description = COALESCE($3, description),
            category    = COALESCE($4, category),
            status      = COALESCE($5, status),
            image       = COALESCE($6, image),
            content     = COALESCE($7, content),
            conclusion  = COALESCE($8, conclusion),
            updated_at  = NOW()
         WHERE id = $9",
            &[
                &payload.title,
                &payload.author,
                &payload.description,
                &payload.category,
                &payload.status,
                &payload.image,
                &payload.content,
                &payload.conclusion,
                &id.into_inner(),
            ],
        )
        .await;

    match res {
        Ok(aff) if aff > 0 => HttpResponse::Ok().json("Article patched"),
        Ok(_) => HttpResponse::NotFound().body("Article not found"),
        Err(e) => HttpResponse::InternalServerError().body(format!("patch error: {e}")),
    }
}

// ===== DELETE =====
async fn delete_article(id: web::Path<i32>) -> impl Responder {
    let client = connect_to_db().await.unwrap();

    let res = client
        .execute("DELETE FROM articles WHERE id=$1", &[&id.into_inner()])
        .await
        .unwrap();

    if res > 0 {
        HttpResponse::Ok().json("Article deleted")
    } else {
        HttpResponse::NotFound().body("Article not found")
    }
}

/* =================== TAMBAHAN =================== */
#[derive(Serialize)]
struct MeResponse {
    id: i32,
    username: String,
    email: String,
    role: Option<String>,
}

async fn get_me(req: HttpRequest) -> impl Responder {
    // Ambil token dari Authorization: Bearer <token>
    let token = match req
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
    {
        Some(t) => t.trim_start_matches("Bearer ").to_string(),
        None => return HttpResponse::Unauthorized().body("No token"),
    };

    let client = match connect_to_db().await {
        Ok(c) => c,
        Err(e) => return HttpResponse::InternalServerError().body(format!("db error: {e}")),
    };

    // Cari user by token
    let row = match client
        .query_opt(
            "SELECT id, username, email, role FROM users WHERE token = $1",
            &[&token],
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return HttpResponse::InternalServerError().body(format!("query error: {e}")),
    };

    match row {
        Some(r) => {
            let me = MeResponse {
                id: r.get("id"),
                username: r.get("username"),
                email: r.get("email"),
                role: r.get("role"),
            };
            HttpResponse::Ok().json(me)
        }
        None => HttpResponse::Unauthorized().body("Invalid token"),
    }
}

/* =================== RESEND OTP =================== */
// ===== RESEND OTP =====
#[derive(Deserialize)]
struct ResendOtpRequest {
    email: String,
}

async fn resend_otp(payload: web::Json<ResendOtpRequest>) -> impl Responder {
    let email_trim = payload.email.trim().to_lowercase();

    let client = match connect_to_db().await {
        Ok(c) => c,
        Err(e) => return HttpResponse::InternalServerError().body(format!("db error: {e}")),
    };

    // Cek user-nya ada & belum terverifikasi
    let row = match client
        .query_opt(
            "SELECT id, is_verified FROM users WHERE lower(email) = $1",
            &[&email_trim],
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return HttpResponse::InternalServerError().body(format!("query error: {e}")),
    };

    let row = match row {
        Some(r) => r,
        None => return HttpResponse::NotFound().body("Email tidak ditemukan"),
    };

    let id: i32 = row.get("id");
    let is_verified: bool = row.get("is_verified");
    if is_verified {
        return HttpResponse::BadRequest().body("Akun sudah terverifikasi");
    }

    // (Opsional) throttle sederhana: kirim ulang maksimal tiap 30 detik
    // Bisa tambahkan kolom otp_last_sent_at di DB untuk kontrol lebih baik.
    // Untuk sederhana, kita skip throttle di contoh ini.

    // Generate OTP baru + expiry 10 menit
    let otp = generate_otp_6();
    let expires = (Utc::now() + Duration::minutes(10)).naive_utc();

    let upd = client
        .execute(
            "UPDATE users SET otp = $1, otp_expires_at = $2, updated_at = NOW() WHERE id = $3",
            &[&otp, &expires, &id],
        )
        .await;

    if let Err(e) = upd {
        return HttpResponse::InternalServerError().body(format!("update error: {e}"));
    }

    // Kirim email
    let subject = "Your OTP Code (Resend)";
    let body = format!("Kode verifikasi kamu: {}", otp);
    if let Err(e) = send_email(&email_trim, subject, &body).await {
        // Kalau pengiriman email gagal, OTP tetap tersimpan—kasih tahu FE biar bisa coba lagi.
        eprintln!("send email error (resend): {e}");
        return HttpResponse::Ok().json(serde_json::json!({
            "message": "OTP digenerate ulang, tapi gagal mengirim email. Coba lagi.",
            "sent": false
        }));
    }

    HttpResponse::Ok().json(serde_json::json!({
        "message": "OTP telah dikirim ulang ke email.",
        "sent": true
    }))
}

/* =================== BOOT =================== */

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    dotenv().ok();
    env_logger::init();

    HttpServer::new(|| {
        App::new()
            .wrap(Cors::permissive()) // dev only
            // USERS
            .route("/users/register", web::post().to(insert_user))
            .route("/users/verified", web::post().to(verify_otp))
            .route("/users/login", web::post().to(login_user))
            .route("/logout", web::post().to(logout))
            .route("/users/email-by-otp", web::post().to(get_email_by_otp))
            .route("/users/data", web::get().to(get_users))
            .route("/users/edit/{id}", web::put().to(update_user_admin))
            .route("/users/{id}", web::patch().to(patch_user))
            .route("/users/delete/{id}", web::delete().to(delete_user))
            .route("/users/edit/{id}", web::get().to(get_user_by_id))
            .route("/users/forgot_password", web::post().to(forgot_password))
            .route("/users/role/{id}", web::put().to(update_role))
            .route("/users/me", web::get().to(get_me))
            .route("/users/resend_otp", web::post().to(resend_otp))
            // ARTICLES
            .route("/articles/create", web::post().to(create_article))
            .route("/articles/data", web::get().to(get_articles))
            .route("/articles/data/{id}", web::get().to(get_article_by_id))
            .route("/articles/edit/{id}", web::put().to(update_article))
            .route("/articles/delete/{id}", web::delete().to(delete_article))
            .route("/articles/{id}", web::patch().to(patch_article))
    })
    .bind(("127.0.0.1", 8080))?
    .run()
    .await
}
