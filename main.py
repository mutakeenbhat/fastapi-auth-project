from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlmodel import SQLModel, Field, Session, create_engine, select
from passlib.context import CryptContext
from jose import jwt, JWTError
from datetime import datetime, timedelta


app = FastAPI()

# ========= CONFIG =========
SECRET_KEY = "CHANGE_THIS_SECRET_KEY"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

DATABASE_URL = "sqlite:///books.db"
engine = create_engine(DATABASE_URL, echo=True)


# ========= MODELS =========
class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    username: str
    password_hash: str


class UserCreate(SQLModel):
    username: str
    password: str


class Token(SQLModel):
    access_token: str
    token_type: str


class Book(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    title: str
    author: str


# ========= STARTUP =========
@app.on_event("startup")
def on_startup():
    SQLModel.metadata.create_all(engine)


# ========= AUTH HELPERS =========
def hash_password(password: str):
    return pwd_context.hash(password)


def verify_password(password: str, hashed: str):
    return pwd_context.verify(password, hashed)


def create_access_token(data: dict):
    data = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    data.update({"exp": expire})
    return jwt.encode(data, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")

        if username is None:
            raise HTTPException(401, "Invalid token")

        with Session(engine) as session:
            user = session.exec(
                select(User).where(User.username == username)
            ).first()

        if not user:
            raise HTTPException(401, "User not found")

        return user

    except JWTError:
        raise HTTPException(401, "Token invalid or expired")


# ========= AUTH ROUTES =========
@app.post("/register")
def register(user: UserCreate):
    with Session(engine) as session:
        existing = session.exec(
            select(User).where(User.username == user.username)
        ).first()

        if existing:
            raise HTTPException(400, "Username already exists")

        new_user = User(
            username=user.username,
            password_hash=hash_password(user.password)
        )

        session.add(new_user)
        session.commit()
        session.refresh(new_user)

        return {"message": "User registered successfully"}


@app.post("/login", response_model=Token)
def login(form: OAuth2PasswordRequestForm = Depends()):
    with Session(engine) as session:
        user = session.exec(
            select(User).where(User.username == form.username)
        ).first()

        if not user or not verify_password(form.password, user.password_hash):
            raise HTTPException(401, "Invalid username or password")

        token = create_access_token({"sub": user.username})

        return {"access_token": token, "token_type": "bearer"}


@app.get("/me")
def get_profile(user: User = Depends(get_current_user)):
    return {"id": user.id, "username": user.username}


# ========= BOOK ROUTES (PROTECTED) =========
@app.get("/")
def home():
    return {"message": "Book API with Authentication is running"}


@app.post("/books")
def create_book(book: Book, user: User = Depends(get_current_user)):
    with Session(engine) as session:
        session.add(book)
        session.commit()
        session.refresh(book)
        return book


@app.get("/books")
def get_books(user: User = Depends(get_current_user)):
    with Session(engine) as session:
        books = session.exec(select(Book)).all()
        return books
