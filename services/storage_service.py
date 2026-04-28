#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
数据存储服务
负责告警记录存储、截图保存和数据库操作
安全加固版本：使用bcrypt密码哈希、统一UTC时间、细化异常处理
"""

import os
import json
import sqlite3
import threading
import traceback
from datetime import datetime, timezone, timedelta
from contextlib import contextmanager
from typing import Optional, Dict, Any, List, Tuple

import cv2
import numpy as np

# 添加项目根目录到路径
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.security import (
    PasswordSecurity,
    PathSecurity,
    DateTimeUtil,
    get_password_security
)


class StorageService:
    """数据存储服务类"""
    
    def __init__(self, config=None):
        """初始化存储服务
        
        Args:
            config: 配置字典
        """
        self.config = config or {}
        
        # 文件存储路径
        self.screenshots_path = self.config.get('files', {}).get('screenshots', 'data/alerts/screenshots')
        self.videos_path = self.config.get('files', {}).get('videos', 'data/alerts/videos')
        self.logs_path = self.config.get('files', {}).get('logs', 'data/logs')
        
        # 数据库配置
        self.db_type = self.config.get('database', {}).get('type', 'sqlite')
        self.sqlite_path = self.config.get('database', {}).get('sqlite_path', 'data/database/driver_monitor.db')
        
        # 数据保留天数
        self.retention_days = self.config.get('retention_days', 30)
        
        # 安全配置
        self.security_config = self.config.get('security', {})
        
        # 线程锁
        self.db_lock = threading.Lock()
        self.file_lock = threading.Lock()
        
        # 密码安全处理器
        self.password_security = get_password_security()
        
        # 日志记录器（简单实现）
        self._init_logger()
        
        # 初始化存储目录
        self._init_directories()
        
        # 初始化数据库
        self._init_database()
        
        self._log_info('StorageService', '数据存储服务初始化完成')
    
    def _init_logger(self):
        """初始化简单的日志记录"""
        import logging
        self.logger = logging.getLogger('StorageService')
        self.logger.setLevel(logging.INFO)
        
        # 避免重复添加处理器
        if not self.logger.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            )
            handler.setFormatter(formatter)
            self.logger.addHandler(handler)
    
    def _log_info(self, module: str, message: str, details: Optional[Dict] = None):
        """记录信息日志"""
        try:
            self.log_event('INFO', module, message, details)
        except Exception:
            pass  # 静默失败，避免日志记录引发的问题
    
    def _log_warning(self, module: str, message: str, details: Optional[Dict] = None):
        """记录警告日志"""
        try:
            self.log_event('WARNING', module, message, details)
        except Exception:
            pass
    
    def _log_error(self, module: str, message: str, error: Optional[Exception] = None, 
                   details: Optional[Dict] = None):
        """记录错误日志"""
        try:
            error_details = details or {}
            if error:
                error_details['error_type'] = type(error).__name__
                error_details['error_message'] = str(error)
                error_details['traceback'] = traceback.format_exc()
            
            self.log_event('ERROR', module, message, error_details)
        except Exception:
            pass
    
    def _init_directories(self):
        """初始化存储目录"""
        directories = [
            self.screenshots_path,
            self.videos_path,
            self.logs_path,
            os.path.dirname(self.sqlite_path) if self.db_type == 'sqlite' else None
        ]
        
        for directory in directories:
            if directory:
                try:
                    os.makedirs(directory, exist_ok=True)
                except Exception as e:
                    self._log_error('StorageService', f'创建目录失败: {directory}', e)
                    raise
    
    def _init_database(self):
        """初始化数据库"""
        if self.db_type == 'sqlite':
            self._init_sqlite_database()
    
    @contextmanager
    def _get_db_connection(self):
        """获取数据库连接（上下文管理器）
        
        Yields:
            sqlite3.Connection: 数据库连接
        """
        if self.db_type == 'sqlite':
            conn = None
            try:
                conn = sqlite3.connect(self.sqlite_path)
                conn.row_factory = sqlite3.Row
                # 启用外键约束
                conn.execute('PRAGMA foreign_keys = ON')
                yield conn
            except sqlite3.Error as e:
                self._log_error('StorageService', '数据库连接失败', e)
                raise
            finally:
                if conn:
                    try:
                        conn.close()
                    except Exception:
                        pass
        else:
            raise ValueError(f"不支持的数据库类型: {self.db_type}")
    
    def _init_sqlite_database(self):
        """初始化SQLite数据库表"""
        with self._get_db_connection() as conn:
            cursor = conn.cursor()
            
            try:
                # 创建用户表
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT UNIQUE NOT NULL,
                        password_hash TEXT NOT NULL,
                        role TEXT DEFAULT 'user',
                        email TEXT,
                        phone TEXT,
                        is_active INTEGER DEFAULT 1,
                        last_login_at TIMESTAMP,
                        failed_login_attempts INTEGER DEFAULT 0,
                        locked_until TIMESTAMP,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                
                # 创建刷新令牌表
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS refresh_tokens (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER NOT NULL,
                        token_jti TEXT UNIQUE NOT NULL,
                        issued_at TIMESTAMP NOT NULL,
                        expires_at TIMESTAMP NOT NULL,
                        revoked_at TIMESTAMP,
                        ip_address TEXT,
                        user_agent TEXT,
                        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                    )
                ''')
                
                # 创建告警记录表
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS alerts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        alert_type TEXT NOT NULL,
                        alert_level TEXT DEFAULT 'medium',
                        message TEXT,
                        details TEXT,
                        screenshot_path TEXT,
                        video_path TEXT,
                        latitude REAL,
                        longitude REAL,
                        speed REAL,
                        vehicle_id TEXT,
                        driver_id TEXT,
                        timestamp TIMESTAMP NOT NULL,
                        is_read INTEGER DEFAULT 0,
                        read_at TIMESTAMP,
                        is_handled INTEGER DEFAULT 0,
                        handled_by INTEGER,
                        handled_at TIMESTAMP,
                        notes TEXT,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (handled_by) REFERENCES users(id)
                    )
                ''')
                
                # 创建系统日志表
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS system_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        log_level TEXT NOT NULL,
                        module TEXT,
                        message TEXT NOT NULL,
                        details TEXT,
                        user_id INTEGER,
                        ip_address TEXT,
                        user_agent TEXT,
                        request_id TEXT,
                        timestamp TIMESTAMP NOT NULL,
                        FOREIGN KEY (user_id) REFERENCES users(id)
                    )
                ''')
                
                # 创建配置参数表
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS config_params (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        param_key TEXT UNIQUE NOT NULL,
                        param_value TEXT,
                        param_type TEXT DEFAULT 'string',
                        description TEXT,
                        category TEXT,
                        is_editable INTEGER DEFAULT 1,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_by INTEGER,
                        FOREIGN KEY (updated_by) REFERENCES users(id)
                    )
                ''')
                
                # 创建索引
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_refresh_tokens_jti ON refresh_tokens(token_jti)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user ON refresh_tokens(user_id)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_type ON alerts(alert_type)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_level ON alerts(alert_level)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON system_logs(timestamp)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_level ON system_logs(log_level)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_user ON system_logs(user_id)')
                
                # 检查默认管理员用户是否存在
                cursor.execute('SELECT id, password_hash FROM users WHERE username = ?', ('admin',))
                row = cursor.fetchone()
                
                if not row:
                    # 创建默认管理员用户
                    default_password = 'Admin@123456'  # 强密码
                    try:
                        password_hash = self.password_security.hash_password(default_password)
                    except ValueError:
                        # 如果密码强度校验失败，使用降级方案
                        import bcrypt
                        password_hash = bcrypt.hashpw(
                            default_password.encode('utf-8'),
                            bcrypt.gensalt(rounds=12)
                        ).decode('utf-8')
                    
                    now = DateTimeUtil.now_iso()
                    cursor.execute('''
                        INSERT INTO users (
                            username, password_hash, role, is_active,
                            created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?)
                    ''', ('admin', password_hash, 'admin', 1, now, now))
                    
                    self._log_info(
                        'StorageService',
                        '默认管理员账户已创建 (用户名: admin, 密码: Admin@123456)',
                        {'password_hint': '首次登录后请立即修改密码'}
                    )
                else:
                    # 检查旧密码格式（SHA256）并迁移
                    password_hash = row['password_hash']
                    if len(password_hash) == 64:  # SHA256哈希长度
                        self._log_info(
                            'StorageService',
                            '检测到旧格式的管理员密码，建议管理员登录后修改密码'
                        )
                
                conn.commit()
                
            except sqlite3.Error as e:
                self._log_error('StorageService', '数据库初始化失败', e)
                conn.rollback()
                raise
    
    def _hash_password(self, password: str) -> str:
        """哈希密码
        
        Args:
            password: 原始密码
            
        Returns:
            str: 哈希后的密码
        """
        try:
            return self.password_security.hash_password(password)
        except ValueError:
            # 密码强度校验失败时的降级处理
            import bcrypt
            return bcrypt.hashpw(
                password.encode('utf-8'),
                bcrypt.gensalt(rounds=12)
            ).decode('utf-8')
    
    def _verify_password(self, password: str, hashed_password: str) -> bool:
        """验证密码
        
        Args:
            password: 原始密码
            hashed_password: 哈希后的密码
            
        Returns:
            bool: 密码是否匹配
        """
        return self.password_security.verify_password(password, hashed_password)
    
    def save_alert(self, alert_data: Dict[str, Any], 
                   frame: Optional[np.ndarray] = None) -> Optional[int]:
        """保存告警记录
        
        Args:
            alert_data: 告警数据字典
            frame: 视频帧（用于保存截图）
            
        Returns:
            int: 告警记录ID，失败返回None
        """
        try:
            alert_type = alert_data.get('type', 'unknown')
            alert_level = alert_data.get('level', 'medium')
            message = alert_data.get('message', '')
            
            # 序列化详情
            try:
                details = json.dumps(alert_data.get('details', {}), ensure_ascii=False)
            except (TypeError, ValueError) as e:
                self._log_warning('StorageService', f'告警详情序列化失败: {e}')
                details = '{}'
            
            screenshot_path = None
            
            # 保存截图（如果提供了帧）
            if frame is not None:
                try:
                    screenshot_path = self._save_screenshot(frame, alert_type)
                except Exception as e:
                    self._log_error('StorageService', f'保存告警截图失败', e, {
                        'alert_type': alert_type
                    })
                    # 继续保存告警记录，即使截图失败
            
            # 保存到数据库
            alert_id = None
            now = DateTimeUtil.now_iso()
            
            with self.db_lock:
                with self._get_db_connection() as conn:
                    cursor = conn.cursor()
                    try:
                        cursor.execute('''
                            INSERT INTO alerts (
                                alert_type, alert_level, message, details, 
                                screenshot_path, timestamp, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ''', (
                            alert_type, alert_level, message, details,
                            screenshot_path, now, now, now
                        ))
                        
                        alert_id = cursor.lastrowid
                        conn.commit()
                        
                    except sqlite3.Error as e:
                        self._log_error('StorageService', '保存告警记录到数据库失败', e)
                        conn.rollback()
                        return None
            
            # 记录日志
            if alert_id:
                self._log_info(
                    'StorageService',
                    f'告警记录已保存: {alert_type} (ID: {alert_id})',
                    {
                        'alert_id': alert_id,
                        'alert_type': alert_type,
                        'alert_level': alert_level
                    }
                )
            
            return alert_id
            
        except Exception as e:
            self._log_error('StorageService', '保存告警记录失败', e)
            return None
    
    def _save_screenshot(self, frame: np.ndarray, alert_type: str) -> Optional[str]:
        """保存告警截图
        
        Args:
            frame: 视频帧
            alert_type: 告警类型
            
        Returns:
            str: 截图文件路径，失败返回None
        """
        with self.file_lock:
            try:
                # 生成安全的文件名
                timestamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
                # 清理告警类型作为文件名的一部分
                safe_alert_type = PathSecurity.sanitize_filename(alert_type)
                filename = f"{safe_alert_type}_{timestamp}.jpg"
                
                # 安全拼接路径
                is_safe, filepath = PathSecurity.safe_join(
                    self.screenshots_path, filename
                )
                
                if not is_safe:
                    self._log_warning(
                        'StorageService',
                        f'截图路径不安全: {filepath}',
                        {'filename': filename}
                    )
                    return None
                
                # 确保目录存在
                os.makedirs(os.path.dirname(filepath), exist_ok=True)
                
                # 保存图片
                success = cv2.imwrite(filepath, frame)
                
                if not success:
                    self._log_warning(
                        'StorageService',
                        f'cv2.imwrite返回失败',
                        {'filepath': filepath}
                    )
                    return None
                
                return filepath
                
            except Exception as e:
                self._log_error('StorageService', '保存截图失败', e)
                return None
    
    def get_alerts(self, alert_type: Optional[str] = None, 
                   alert_level: Optional[str] = None,
                   start_time: Optional[datetime] = None,
                   end_time: Optional[datetime] = None,
                   is_read: Optional[bool] = None,
                   is_handled: Optional[bool] = None,
                   limit: int = 100,
                   offset: int = 0) -> List[Dict[str, Any]]:
        """查询告警记录
        
        Args:
            alert_type: 告警类型过滤
            alert_level: 告警等级过滤
            start_time: 开始时间
            end_time: 结束时间
            is_read: 是否已读
            is_handled: 是否已处理
            limit: 返回数量限制
            offset: 偏移量
            
        Returns:
            list: 告警记录列表
        """
        try:
            conditions = []
            params = []
            
            query = '''
                SELECT a.*, u.username as handled_by_name
                FROM alerts a
                LEFT JOIN users u ON a.handled_by = u.id
                WHERE 1=1
            '''
            
            if alert_type:
                conditions.append('a.alert_type = ?')
                params.append(alert_type)
            
            if alert_level:
                conditions.append('a.alert_level = ?')
                params.append(alert_level)
            
            if start_time:
                conditions.append('a.timestamp >= ?')
                params.append(DateTimeUtil.format_iso(start_time))
            
            if end_time:
                conditions.append('a.timestamp <= ?')
                params.append(DateTimeUtil.format_iso(end_time))
            
            if is_read is not None:
                conditions.append('a.is_read = ?')
                params.append(1 if is_read else 0)
            
            if is_handled is not None:
                conditions.append('a.is_handled = ?')
                params.append(1 if is_handled else 0)
            
            if conditions:
                query += ' AND ' + ' AND '.join(conditions)
            
            query += ' ORDER BY a.timestamp DESC LIMIT ? OFFSET ?'
            params.extend([limit, offset])
            
            with self._get_db_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, params)
                rows = cursor.fetchall()
                
                # 转换为字典列表
                alerts = []
                for row in rows:
                    alert = dict(row)
                    # 解析details JSON
                    if alert.get('details'):
                        try:
                            alert['details'] = json.loads(alert['details'])
                        except (json.JSONDecodeError, TypeError):
                            alert['details'] = {}
                    alerts.append(alert)
                
                return alerts
                
        except Exception as e:
            self._log_error('StorageService', '查询告警记录失败', e)
            return []
    
    def get_alert_by_id(self, alert_id: int) -> Optional[Dict[str, Any]]:
        """根据ID获取告警记录
        
        Args:
            alert_id: 告警ID
            
        Returns:
            dict: 告警记录，不存在返回None
        """
        try:
            with self._get_db_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT a.*, u.username as handled_by_name
                    FROM alerts a
                    LEFT JOIN users u ON a.handled_by = u.id
                    WHERE a.id = ?
                ''', (alert_id,))
                
                row = cursor.fetchone()
                if row:
                    alert = dict(row)
                    if alert.get('details'):
                        try:
                            alert['details'] = json.loads(alert['details'])
                        except (json.JSONDecodeError, TypeError):
                            alert['details'] = {}
                    return alert
                return None
                
        except Exception as e:
            self._log_error('StorageService', f'获取告警详情失败 (ID: {alert_id})', e)
            return None
    
    def update_alert(self, alert_id: int, updates: Dict[str, Any]) -> bool:
        """更新告警记录
        
        Args:
            alert_id: 告警ID
            updates: 更新的字段字典
            
        Returns:
            bool: 是否成功
        """
        try:
            allowed_fields = ['is_read', 'is_handled', 'handled_by', 'notes']
            
            # 过滤允许的字段
            update_fields = {k: v for k, v in updates.items() if k in allowed_fields}
            
            if not update_fields:
                self._log_warning(
                    'StorageService',
                    f'更新告警没有有效字段 (ID: {alert_id})'
                )
                return False
            
            # 添加更新时间
            update_fields['updated_at'] = DateTimeUtil.now_iso()
            
            # 添加处理时间
            if 'is_handled' in update_fields and update_fields['is_handled']:
                update_fields['handled_at'] = DateTimeUtil.now_iso()
            
            # 添加已读时间
            if 'is_read' in update_fields and update_fields['is_read']:
                update_fields['read_at'] = DateTimeUtil.now_iso()
            
            # 构建SQL
            set_clause = ', '.join([f'{k} = ?' for k in update_fields.keys()])
            values = list(update_fields.values()) + [alert_id]
            
            with self.db_lock:
                with self._get_db_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute(f'''
                        UPDATE alerts SET {set_clause} WHERE id = ?
                    ''', values)
                    conn.commit()
                    
                    success = cursor.rowcount > 0
                    
                    if success:
                        self._log_info(
                            'StorageService',
                            f'告警记录已更新 (ID: {alert_id})',
                            {'updates': list(update_fields.keys())}
                        )
                    
                    return success
                    
        except Exception as e:
            self._log_error('StorageService', f'更新告警记录失败 (ID: {alert_id})', e)
            return False
    
    def log_event(self, log_level: str, module: str, message: str,
                  details: Optional[Dict[str, Any]] = None,
                  user_id: Optional[int] = None,
                  ip_address: Optional[str] = None,
                  user_agent: Optional[str] = None) -> bool:
        """记录系统日志
        
        Args:
            log_level: 日志级别 (DEBUG, INFO, WARNING, ERROR, CRITICAL)
            module: 模块名称
            message: 日志消息
            details: 详细信息
            user_id: 用户ID
            ip_address: IP地址
            user_agent: 用户代理
            
        Returns:
            bool: 是否成功
        """
        try:
            # 序列化详情
            details_json = None
            if details:
                try:
                    details_json = json.dumps(details, ensure_ascii=False)
                except (TypeError, ValueError):
                    details_json = json.dumps({'raw': str(details)}, ensure_ascii=False)
            
            now = DateTimeUtil.now_iso()
            
            with self.db_lock:
                with self._get_db_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute('''
                        INSERT INTO system_logs (
                            log_level, module, message, details,
                            user_id, ip_address, user_agent, timestamp
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        log_level, module, message, details_json,
                        user_id, ip_address, user_agent, now
                    ))
                    conn.commit()
                    
                    return True
                    
        except Exception as e:
            # 日志记录失败时不抛出异常
            try:
                import traceback
                print(f"[LOGGING_ERROR] {log_level} - {module} - {message}")
                print(f"[LOGGING_ERROR] Original error: {e}")
                traceback.print_exc()
            except Exception:
                pass
            return False
    
    def get_logs(self, log_level: Optional[str] = None,
                 module: Optional[str] = None,
                 start_time: Optional[datetime] = None,
                 end_time: Optional[datetime] = None,
                 user_id: Optional[int] = None,
                 limit: int = 100,
                 offset: int = 0) -> List[Dict[str, Any]]:
        """查询系统日志
        
        Args:
            log_level: 日志级别过滤
            module: 模块过滤
            start_time: 开始时间
            end_time: 结束时间
            user_id: 用户ID
            limit: 返回数量限制
            offset: 偏移量
            
        Returns:
            list: 日志记录列表
        """
        try:
            conditions = []
            params = []
            
            query = '''
                SELECT l.*, u.username
                FROM system_logs l
                LEFT JOIN users u ON l.user_id = u.id
                WHERE 1=1
            '''
            
            if log_level:
                conditions.append('l.log_level = ?')
                params.append(log_level)
            
            if module:
                conditions.append('l.module = ?')
                params.append(module)
            
            if start_time:
                conditions.append('l.timestamp >= ?')
                params.append(DateTimeUtil.format_iso(start_time))
            
            if end_time:
                conditions.append('l.timestamp <= ?')
                params.append(DateTimeUtil.format_iso(end_time))
            
            if user_id:
                conditions.append('l.user_id = ?')
                params.append(user_id)
            
            if conditions:
                query += ' AND ' + ' AND '.join(conditions)
            
            query += ' ORDER BY l.timestamp DESC LIMIT ? OFFSET ?'
            params.extend([limit, offset])
            
            with self._get_db_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, params)
                rows = cursor.fetchall()
                
                logs = []
                for row in rows:
                    log = dict(row)
                    if log.get('details'):
                        try:
                            log['details'] = json.loads(log['details'])
                        except (json.JSONDecodeError, TypeError):
                            log['details'] = {}
                    logs.append(log)
                
                return logs
                
        except Exception as e:
            self._log_error('StorageService', '查询系统日志失败', e)
            return []
    
    def get_statistics(self, start_time: Optional[datetime] = None,
                       end_time: Optional[datetime] = None) -> Dict[str, Any]:
        """获取告警统计数据
        
        Args:
            start_time: 开始时间
            end_time: 结束时间
            
        Returns:
            dict: 统计数据
        """
        try:
            conditions = []
            params = []
            
            base_query = 'FROM alerts WHERE 1=1'
            
            if start_time:
                conditions.append('timestamp >= ?')
                params.append(DateTimeUtil.format_iso(start_time))
            
            if end_time:
                conditions.append('timestamp <= ?')
                params.append(DateTimeUtil.format_iso(end_time))
            
            if conditions:
                base_query += ' AND ' + ' AND '.join(conditions)
            
            with self._get_db_connection() as conn:
                cursor = conn.cursor()
                
                # 总数统计
                cursor.execute(f'SELECT COUNT(*) as total {base_query}', params)
                total = cursor.fetchone()['total']
                
                # 按类型统计
                cursor.execute(f'''
                    SELECT alert_type, COUNT(*) as count
                    {base_query}
                    GROUP BY alert_type
                    ORDER BY count DESC
                ''', params)
                by_type = [dict(row) for row in cursor.fetchall()]
                
                # 按等级统计
                cursor.execute(f'''
                    SELECT alert_level, COUNT(*) as count
                    {base_query}
                    GROUP BY alert_level
                    ORDER BY count DESC
                ''', params)
                by_level = [dict(row) for row in cursor.fetchall()]
                
                # 按小时统计（近24小时）
                cursor.execute(f'''
                    SELECT strftime('%Y-%m-%d %H:00', timestamp) as hour,
                           COUNT(*) as count
                    {base_query}
                    GROUP BY hour
                    ORDER BY hour DESC
                    LIMIT 24
                ''', params)
                by_hour = [dict(row) for row in cursor.fetchall()]
                
                # 未处理统计
                cursor.execute(f'''
                    SELECT COUNT(*) as count
                    {base_query} AND is_handled = 0
                ''', params)
                unhandled = cursor.fetchone()['count']
                
                # 未读统计
                cursor.execute(f'''
                    SELECT COUNT(*) as count
                    {base_query} AND is_read = 0
                ''', params)
                unread = cursor.fetchone()['count']
                
                return {
                    'total': total,
                    'by_type': by_type,
                    'by_level': by_level,
                    'by_hour': by_hour,
                    'unhandled': unhandled,
                    'unread': unread
                }
                
        except Exception as e:
            self._log_error('StorageService', '获取统计数据失败', e)
            return {
                'total': 0,
                'by_type': [],
                'by_level': [],
                'by_hour': [],
                'unhandled': 0,
                'unread': 0
            }
    
    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        """获取用户信息
        
        Args:
            username: 用户名
            
        Returns:
            dict: 用户信息，不存在返回None
        """
        try:
            with self._get_db_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT * FROM users WHERE username = ?
                ''', (username,))
                
                row = cursor.fetchone()
                if row:
                    user = dict(row)
                    # 移除敏感信息
                    user.pop('password_hash', None)
                    return user
                return None
                
        except Exception as e:
            self._log_error('StorageService', f'获取用户信息失败: {username}', e)
            return None
    
    def get_user_by_id(self, user_id: int) -> Optional[Dict[str, Any]]:
        """根据ID获取用户
        
        Args:
            user_id: 用户ID
            
        Returns:
            dict: 用户信息，不存在返回None
        """
        try:
            with self._get_db_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
                row = cursor.fetchone()
                if row:
                    user = dict(row)
                    user.pop('password_hash', None)
                    return user
                return None
                
        except Exception as e:
            self._log_error('StorageService', f'获取用户信息失败 (ID: {user_id})', e)
            return None
    
    def verify_user(self, username: str, password: str,
                    ip_address: Optional[str] = None) -> Tuple[Optional[Dict[str, Any]], str]:
        """验证用户登录
        
        Args:
            username: 用户名
            password: 密码
            ip_address: IP地址（用于记录）
            
        Returns:
            tuple: (用户信息或None, 状态消息)
        """
        try:
            with self._get_db_connection() as conn:
                cursor = conn.cursor()
                
                # 先查询用户（包括锁定状态）
                cursor.execute('''
                    SELECT * FROM users WHERE username = ?
                ''', (username,))
                
                row = cursor.fetchone()
                
                if not row:
                    # 用户不存在，返回通用错误信息（防止用户名枚举）
                    self._log_warning(
                        'Auth',
                        f'登录尝试失败: 用户不存在',
                        {'username': username, 'ip_address': ip_address}
                    )
                    return None, '用户名或密码错误'
                
                user = dict(row)
                
                # 检查账户是否被锁定
                locked_until = user.get('locked_until')
                if locked_until:
                    try:
                        lock_time = DateTimeUtil.from_iso(locked_until)
                        if lock_time > DateTimeUtil.now_utc():
                            remaining = int((lock_time - DateTimeUtil.now_utc()).total_seconds() / 60)
                            self._log_warning(
                                'Auth',
                                f'登录尝试被拒绝: 账户已锁定',
                                {'username': username, 'ip_address': ip_address}
                            )
                            return None, f'账户已锁定，请在 {remaining} 分钟后重试'
                    except Exception:
                        pass
                
                # 验证密码
                password_hash = user.get('password_hash', '')
                is_valid = False
                
                if len(password_hash) == 64:  # 旧的SHA256格式
                    import hashlib
                    input_hash = hashlib.sha256(password.encode()).hexdigest()
                    is_valid = (input_hash == password_hash)
                    
                    # 如果密码正确，迁移到新格式
                    if is_valid:
                        try:
                            new_hash = self._hash_password(password)
                            cursor.execute('''
                                UPDATE users SET password_hash = ?, updated_at = ?
                                WHERE id = ?
                            ''', (new_hash, DateTimeUtil.now_iso(), user['id']))
                            conn.commit()
                            self._log_info(
                                'Auth',
                                f'用户密码已从SHA256迁移到bcrypt: {username}'
                            )
                        except Exception as e:
                            self._log_warning(
                                'Auth',
                                f'密码迁移失败: {username}',
                                {'error': str(e)}
                            )
                else:
                    # 新的bcrypt格式
                    is_valid = self._verify_password(password, password_hash)
                
                now = DateTimeUtil.now_iso()
                
                if not is_valid:
                    # 密码错误，增加失败计数
                    failed_attempts = (user.get('failed_login_attempts') or 0) + 1
                    
                    # 锁定策略：连续失败5次锁定30分钟
                    lock_until = None
                    if failed_attempts >= 5:
                        lock_time = DateTimeUtil.now_utc() + timedelta(minutes=30)
                        lock_until = DateTimeUtil.format_iso(lock_time)
                        failed_attempts = 0  # 重置计数
                    
                    cursor.execute('''
                        UPDATE users 
                        SET failed_login_attempts = ?, locked_until = ?, updated_at = ?
                        WHERE id = ?
                    ''', (failed_attempts, lock_until, now, user['id']))
                    conn.commit()
                    
                    self._log_warning(
                        'Auth',
                        f'登录失败: 密码错误',
                        {
                            'username': username,
                            'ip_address': ip_address,
                            'failed_attempts': failed_attempts,
                            'locked': lock_until is not None
                        }
                    )
                    
                    return None, '用户名或密码错误'
                
                # 登录成功，重置失败计数
                cursor.execute('''
                    UPDATE users 
                    SET failed_login_attempts = 0, locked_until = NULL,
                        last_login_at = ?, updated_at = ?
                    WHERE id = ?
                ''', (now, now, user['id']))
                conn.commit()
                
                # 移除敏感信息
                user.pop('password_hash', None)
                user.pop('failed_login_attempts', None)
                user.pop('locked_until', None)
                
                self._log_info(
                    'Auth',
                    f'用户登录成功: {username}',
                    {'username': username, 'ip_address': ip_address}
                )
                
                return user, '登录成功'
                
        except Exception as e:
            self._log_error('StorageService', f'用户验证失败: {username}', e)
            return None, '登录验证失败'
    
    def validate_password_strength(self, password: str) -> Tuple[bool, str]:
        """验证密码强度
        
        Args:
            password: 密码
            
        Returns:
            tuple: (是否有效, 错误信息)
        """
        return self.password_security.validate_password_strength(password)
    
    def create_user(self, username: str, password: str,
                    role: str = 'user',
                    email: Optional[str] = None,
                    phone: Optional[str] = None,
                    created_by: Optional[int] = None) -> Tuple[Optional[int], str]:
        """创建用户
        
        Args:
            username: 用户名
            password: 密码
            role: 角色
            email: 邮箱
            phone: 电话
            created_by: 创建者用户ID
            
        Returns:
            tuple: (用户ID或None, 状态消息)
        """
        try:
            # 验证密码强度
            is_valid, error = self.validate_password_strength(password)
            if not is_valid:
                return None, f'密码强度不足: {error}'
            
            # 哈希密码
            password_hash = self._hash_password(password)
            
            now = DateTimeUtil.now_iso()
            
            with self.db_lock:
                with self._get_db_connection() as conn:
                    cursor = conn.cursor()
                    try:
                        cursor.execute('''
                            INSERT INTO users (
                                username, password_hash, role, email, phone,
                                is_active, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ''', (
                            username, password_hash, role, email, phone,
                            1, now, now
                        ))
                        conn.commit()
                        
                        user_id = cursor.lastrowid
                        
                        self._log_info(
                            'UserManagement',
                            f'用户已创建: {username}',
                            {
                                'user_id': user_id,
                                'username': username,
                                'role': role,
                                'created_by': created_by
                            }
                        )
                        
                        return user_id, '用户创建成功'
                        
                    except sqlite3.IntegrityError:
                        return None, f"用户名 '{username}' 已存在"
                        
        except Exception as e:
            self._log_error('StorageService', f'创建用户失败: {username}', e)
            return None, f'创建用户失败: {str(e)}'
    
    def update_user(self, user_id: int, updates: Dict[str, Any],
                    updated_by: Optional[int] = None) -> Tuple[bool, str]:
        """更新用户信息
        
        Args:
            user_id: 用户ID
            updates: 更新字段
            updated_by: 更新者用户ID
            
        Returns:
            tuple: (是否成功, 状态消息)
        """
        try:
            allowed_fields = ['email', 'phone', 'is_active', 'role']
            
            update_fields = {k: v for k, v in updates.items() if k in allowed_fields}
            
            # 处理密码更新
            if 'password' in updates and updates['password']:
                password = updates['password']
                
                # 验证密码强度
                is_valid, error = self.validate_password_strength(password)
                if not is_valid:
                    return False, f'密码强度不足: {error}'
                
                update_fields['password_hash'] = self._hash_password(password)
            
            if not update_fields:
                return False, '没有要更新的字段'
            
            update_fields['updated_at'] = DateTimeUtil.now_iso()
            
            set_clause = ', '.join([f'{k} = ?' for k in update_fields.keys()])
            values = list(update_fields.values()) + [user_id]
            
            with self.db_lock:
                with self._get_db_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute(f'''
                        UPDATE users SET {set_clause} WHERE id = ?
                    ''', values)
                    conn.commit()
                    
                    success = cursor.rowcount > 0
                    
                    if success:
                        # 移除密码哈希，不记录到日志
                        log_updates = [k for k in update_fields.keys() if k != 'password_hash']
                        self._log_info(
                            'UserManagement',
                            f'用户信息已更新 (ID: {user_id})',
                            {
                                'user_id': user_id,
                                'updates': log_updates,
                                'updated_by': updated_by
                            }
                        )
                        return True, '用户信息更新成功'
                    else:
                        return False, '用户不存在'
                        
        except Exception as e:
            self._log_error('StorageService', f'更新用户失败 (ID: {user_id})', e)
            return False, f'更新用户失败: {str(e)}'
    
    def get_all_users(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        """获取所有用户
        
        Args:
            limit: 返回数量限制
            offset: 偏移量
            
        Returns:
            list: 用户列表
        """
        try:
            with self._get_db_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT id, username, role, email, phone, is_active, 
                           last_login_at, created_at
                    FROM users
                    ORDER BY created_at DESC
                    LIMIT ? OFFSET ?
                ''', (limit, offset))
                
                users = [dict(row) for row in cursor.fetchall()]
                return users
                
        except Exception as e:
            self._log_error('StorageService', '获取用户列表失败', e)
            return []
    
    def save_refresh_token(self, user_id: int, token_jti: str,
                           expires_at: datetime,
                           ip_address: Optional[str] = None,
                           user_agent: Optional[str] = None) -> bool:
        """保存刷新令牌
        
        Args:
            user_id: 用户ID
            token_jti: 令牌唯一标识
            expires_at: 过期时间
            ip_address: IP地址
            user_agent: 用户代理
            
        Returns:
            bool: 是否成功
        """
        try:
            now = DateTimeUtil.now_iso()
            expires_iso = DateTimeUtil.format_iso(expires_at)
            
            with self.db_lock:
                with self._get_db_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute('''
                        INSERT INTO refresh_tokens (
                            user_id, token_jti, issued_at, expires_at,
                            ip_address, user_agent
                        ) VALUES (?, ?, ?, ?, ?, ?)
                    ''', (user_id, token_jti, now, expires_iso, ip_address, user_agent))
                    conn.commit()
                    
                    return True
                    
        except Exception as e:
            self._log_error('StorageService', f'保存刷新令牌失败 (用户ID: {user_id})', e)
            return False
    
    def revoke_refresh_token(self, token_jti: str) -> bool:
        """撤销刷新令牌
        
        Args:
            token_jti: 令牌唯一标识
            
        Returns:
            bool: 是否成功
        """
        try:
            now = DateTimeUtil.now_iso()
            
            with self.db_lock:
                with self._get_db_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute('''
                        UPDATE refresh_tokens 
                        SET revoked_at = ?
                        WHERE token_jti = ? AND revoked_at IS NULL
                    ''', (now, token_jti))
                    conn.commit()
                    
                    return cursor.rowcount > 0
                    
        except Exception as e:
            self._log_error('StorageService', f'撤销刷新令牌失败', e)
            return False
    
    def is_refresh_token_valid(self, token_jti: str) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """检查刷新令牌是否有效
        
        Args:
            token_jti: 令牌唯一标识
            
        Returns:
            tuple: (是否有效, 令牌信息)
        """
        try:
            with self._get_db_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT * FROM refresh_tokens 
                    WHERE token_jti = ?
                ''', (token_jti,))
                
                row = cursor.fetchone()
                
                if not row:
                    return False, None
                
                token_info = dict(row)
                
                # 检查是否已撤销
                if token_info.get('revoked_at'):
                    return False, token_info
                
                # 检查是否过期
                try:
                    expires_at = DateTimeUtil.from_iso(token_info['expires_at'])
                    if expires_at < DateTimeUtil.now_utc():
                        return False, token_info
                except Exception:
                    pass
                
                return True, token_info
                
        except Exception as e:
            self._log_error('StorageService', f'检查刷新令牌有效性失败', e)
            return False, None
    
    def cleanup_old_data(self, days: Optional[int] = None):
        """清理过期数据
        
        Args:
            days: 保留天数，默认使用配置中的值
        """
        days = days or self.retention_days
        
        try:
            cutoff_time = DateTimeUtil.now_utc() - timedelta(days=days)
            cutoff_str = DateTimeUtil.format_iso(cutoff_time)
            
            with self.db_lock:
                with self._get_db_connection() as conn:
                    cursor = conn.cursor()
                    
                    # 删除过期告警记录及其截图
                    cursor.execute('''
                        SELECT screenshot_path FROM alerts 
                        WHERE timestamp < ?
                    ''', (cutoff_str,))
                    
                    deleted_count = 0
                    for row in cursor.fetchall():
                        screenshot_path = row['screenshot_path']
                        if screenshot_path and os.path.exists(screenshot_path):
                            try:
                                os.remove(screenshot_path)
                                deleted_count += 1
                            except Exception as e:
                                self._log_warning(
                                    'StorageService',
                                    f'删除过期截图失败: {screenshot_path}',
                                    {'error': str(e)}
                                )
                    
                    # 删除过期告警记录
                    cursor.execute('DELETE FROM alerts WHERE timestamp < ?', (cutoff_str,))
                    alerts_deleted = cursor.rowcount
                    
                    # 删除过期日志
                    cursor.execute('DELETE FROM system_logs WHERE timestamp < ?', (cutoff_str,))
                    logs_deleted = cursor.rowcount
                    
                    # 删除过期的刷新令牌
                    cursor.execute('DELETE FROM refresh_tokens WHERE expires_at < ?', (cutoff_str,))
                    tokens_deleted = cursor.rowcount
                    
                    conn.commit()
                    
                    self._log_info(
                        'StorageService',
                        f'已清理 {days} 天前的过期数据',
                        {
                            'days': days,
                            'screenshots_deleted': deleted_count,
                            'alerts_deleted': alerts_deleted,
                            'logs_deleted': logs_deleted,
                            'tokens_deleted': tokens_deleted
                        }
                    )
                    
        except Exception as e:
            self._log_error('StorageService', '清理过期数据失败', e)
