use serde::{Serialize, Serializer};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("数据库错误: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("文件 IO 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("数据序列化错误: {0}")]
    Json(#[from] serde_json::Error),
    #[allow(dead_code)]
    #[error("系统采集失败: {0}")]
    Collector(String),
    #[error("参数无效: {0}")]
    InvalidArg(String),
    #[allow(dead_code)]
    #[error("当前系统不支持: {0}")]
    Unsupported(String),
    #[error("桌面框架错误: {0}")]
    Tauri(#[from] tauri::Error),
    #[error("ZIP 归档错误: {0}")]
    Zip(#[from] zip::result::ZipError),
}

impl Serialize for AppError {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

pub type AppResult<T> = Result<T, AppError>;
