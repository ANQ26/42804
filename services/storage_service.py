#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
数据存储服务
负责告警记录存储、截图保存和数据库操作
"""

import os
import json
import sqlite3
import threading
from datetime import datetime
from contextlib import contextmanager

import cv2
import numpy as np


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
        
        # 线程锁
        self.db_lock = threading.Lock()
        self.file_lock = threading.Lock()
        
        # 初始化存储目录
        self._init_directories()
        
        # 初始化数据库
        self._init_database()
    
    def _init_directories(self):
        """初始化存储目录"""
        directories = [
            self.screenshots_path,
            self.videos_path,
            self.logs_path,
            os.path.dirname(self.sqlite_path) if self.db_type == 'sqlite' else None
        ]
        
        for directory in directories:
            if directory and not os.path.exists(directory):
                os.makedirs(directory, exist_ok=True)
    
    def _init_database(self):
        """初始化数据库"""
        if self.db_type == 'sqlite':
            self._init_sqlite_database()
    
    @contextmanager
    def _get_db_connection(self):
        """获取数据库连接（上下文管理器）"""
        if self.db_type == 'sqlite':
            conn = sqlite3.connect(self.sqlite_path)
            conn.row_factory = sqlite3.Row
            try:
                yield conn
            finally:
                conn.close()
    
    def _init_sqlite_database(self):
        """初始化SQLite数据库表"""
        with self._get_db_connection() as conn:
            cursor = conn.cursor()
            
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
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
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
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    is_read INTEGER DEFAULT 0,
                    is_handled INTEGER DEFAULT 0,
                    handled_by INTEGER,
                    handled_at TIMESTAMP,
                    notes TEXT,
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
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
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
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_type ON alerts(alert_type)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_level ON alerts(alert_level)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON system_logs(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_level ON system_logs(log_level)')
            
            # 检查默认管理员用户是否存在
            cursor.execute('SELECT id FROM users WHERE username = ?', ('admin',))
            if not cursor.fetchone():
                # 创建默认管理员用户（密码: admin123）
                import hashlib
                password_hash = hashlib.sha256('admin123'.encode()).hexdigest()
                cursor.execute('''
                    INSERT INTO users (username, password_hash, role, is_active)
                    VALUES (?, ?, ?, ?)
                ''', ('admin', password_hash, 'admin', 1))
            
            conn.commit()
    
    def save_alert(self, alert_data, frame=None):
        """保存告警记录
        
        Args:
            alert_data: 告警数据字典
            frame: 视频帧（用于保存截图）
            
        Returns:
            int: 告警记录ID
        """
        alert_type = alert_data.get('type', 'unknown')
        alert_level = alert_data.get('level', 'medium')
        message = alert_data.get('message', '')
        details = json.dumps(alert_data.get('details', {}), ensure_ascii=False)
        
        screenshot_path = None
        
        # 保存截图（如果提供了帧）
        if frame is not None:
            screenshot_path = self._save_screenshot(frame, alert_type)
        
        # 保存到数据库
        with self.db_lock:
            with self._get_db_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO alerts (
                        alert_type, alert_level, message, details, 
                        screenshot_path, timestamp
                    ) VALUES (?, ?, ?, ?, ?, ?)
                ''', (
                    alert_type, alert_level, message, details,
                    screenshot_path, datetime.now().isoformat()
                ))
                
                alert_id = cursor.lastrowid
                conn.commit()
        
        # 记录日志
        self.log_event(
            log_level='WARNING',
            module='StorageService',
            message=f'告警记录已保存: {alert_type} (ID: {alert_id})',
            details=details
        )
        
        return alert_id
    
    def _save_screenshot(self, frame, alert_type):
        """保存告警截图
        
        Args:
            frame: 视频帧
            alert_type: 告警类型
            
        Returns:
            str: 截图文件路径
        """
        with self.file_lock:
            # 生成文件名
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
            filename = f"{alert_type}_{timestamp}.jpg"
            filepath = os.path.join(self.screenshots_path, filename)
            
            # 确保目录存在
            os.makedirs(os.path.dirname(filepath), exist_ok=True)
            
            # 保存图片
            cv2.imwrite(filepath, frame)
            
            return filepath
    
    def get_alerts(self, alert_type=None, alert_level=None, start_time=None, 
                   end_time=None, is_read=None, is_handled=None, 
                   limit=100, offset=0):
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
            params.append(start_time.isoformat() if isinstance(start_time, datetime) else start_time)
        
        if end_time:
            conditions.append('a.timestamp <= ?')
            params.append(end_time.isoformat() if isinstance(end_time, datetime) else end_time)
        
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
                    except:
                        pass
                alerts.append(alert)
            
            return alerts
    
    def get_alert_by_id(self, alert_id):
        """根据ID获取告警记录
        
        Args:
            alert_id: 告警ID
            
        Returns:
            dict: 告警记录
        """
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
                    except:
                        pass
                return alert
            return None
    
    def update_alert(self, alert_id, updates):
        """更新告警记录
        
        Args:
            alert_id: 告警ID
            updates: 更新的字段字典
            
        Returns:
            bool: 是否成功
        """
        allowed_fields = ['is_read', 'is_handled', 'handled_by', 'handled_at', 'notes']
        
        # 过滤允许的字段
        update_fields = {k: v for k, v in updates.items() if k in allowed_fields}
        
        if not update_fields:
            return False
        
        # 添加更新时间
        update_fields['handled_at'] = datetime.now().isoformat()
        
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
                
                return cursor.rowcount > 0
    
    def log_event(self, log_level, module, message, details=None, user_id=None, ip_address=None):
        """记录系统日志
        
        Args:
            log_level: 日志级别 (DEBUG, INFO, WARNING, ERROR, CRITICAL)
            module: 模块名称
            message: 日志消息
            details: 详细信息
            user_id: 用户ID
            ip_address: IP地址
        """
        details_json = json.dumps(details, ensure_ascii=False) if details else None
        
        with self.db_lock:
            with self._get_db_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO system_logs (
                        log_level, module, message, details,
                        user_id, ip_address, timestamp
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (
                    log_level, module, message, details_json,
                    user_id, ip_address, datetime.now().isoformat()
                ))
                conn.commit()
    
    def get_logs(self, log_level=None, module=None, start_time=None, 
                 end_time=None, user_id=None, limit=100, offset=0):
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
            params.append(start_time.isoformat() if isinstance(start_time, datetime) else start_time)
        
        if end_time:
            conditions.append('l.timestamp <= ?')
            params.append(end_time.isoformat() if isinstance(end_time, datetime) else end_time)
        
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
                    except:
                        pass
                logs.append(log)
            
            return logs
    
    def get_statistics(self, start_time=None, end_time=None):
        """获取告警统计数据
        
        Args:
            start_time: 开始时间
            end_time: 结束时间
            
        Returns:
            dict: 统计数据
        """
        conditions = []
        params = []
        
        base_query = 'FROM alerts WHERE 1=1'
        
        if start_time:
            conditions.append('timestamp >= ?')
            params.append(start_time.isoformat() if isinstance(start_time, datetime) else start_time)
        
        if end_time:
            conditions.append('timestamp <= ?')
            params.append(end_time.isoformat() if isinstance(end_time, datetime) else end_time)
        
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
            
            return {
                'total': total,
                'by_type': by_type,
                'by_level': by_level,
                'by_hour': by_hour,
                'unhandled': unhandled
            }
    
    def get_user(self, username):
        """获取用户信息
        
        Args:
            username: 用户名
            
        Returns:
            dict: 用户信息
        """
        with self._get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM users WHERE username = ?
            ''', (username,))
            
            row = cursor.fetchone()
            return dict(row) if row else None
    
    def get_user_by_id(self, user_id):
        """根据ID获取用户
        
        Args:
            user_id: 用户ID
            
        Returns:
            dict: 用户信息
        """
        with self._get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
            row = cursor.fetchone()
            return dict(row) if row else None
    
    def verify_user(self, username, password):
        """验证用户登录
        
        Args:
            username: 用户名
            password: 密码
            
        Returns:
            dict: 用户信息（验证成功），None（验证失败）
        """
        import hashlib
        password_hash = hashlib.sha256(password.encode()).hexdigest()
        
        with self._get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM users 
                WHERE username = ? AND password_hash = ? AND is_active = 1
            ''', (username, password_hash))
            
            row = cursor.fetchone()
            if row:
                user = dict(row)
                # 移除敏感信息
                user.pop('password_hash', None)
                return user
            return None
    
    def create_user(self, username, password, role='user', email=None, phone=None):
        """创建用户
        
        Args:
            username: 用户名
            password: 密码
            role: 角色
            email: 邮箱
            phone: 电话
            
        Returns:
            int: 用户ID
        """
        import hashlib
        password_hash = hashlib.sha256(password.encode()).hexdigest()
        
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
                        1, datetime.now().isoformat(), datetime.now().isoformat()
                    ))
                    conn.commit()
                    return cursor.lastrowid
                except sqlite3.IntegrityError:
                    raise ValueError(f"用户名 '{username}' 已存在")
    
    def update_user(self, user_id, updates):
        """更新用户信息
        
        Args:
            user_id: 用户ID
            updates: 更新字段
            
        Returns:
            bool: 是否成功
        """
        allowed_fields = ['email', 'phone', 'is_active', 'role']
        
        update_fields = {k: v for k, v in updates.items() if k in allowed_fields}
        
        if 'password' in updates:
            import hashlib
            update_fields['password_hash'] = hashlib.sha256(updates['password'].encode()).hexdigest()
        
        if not update_fields:
            return False
        
        update_fields['updated_at'] = datetime.now().isoformat()
        
        set_clause = ', '.join([f'{k} = ?' for k in update_fields.keys()])
        values = list(update_fields.values()) + [user_id]
        
        with self.db_lock:
            with self._get_db_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(f'''
                    UPDATE users SET {set_clause} WHERE id = ?
                ''', values)
                conn.commit()
                return cursor.rowcount > 0
    
    def get_all_users(self, limit=100, offset=0):
        """获取所有用户
        
        Args:
            limit: 返回数量限制
            offset: 偏移量
            
        Returns:
            list: 用户列表
        """
        with self._get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT id, username, role, email, phone, is_active, created_at
                FROM users
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?
            ''', (limit, offset))
            
            users = [dict(row) for row in cursor.fetchall()]
            return users
    
    def cleanup_old_data(self, days=None):
        """清理过期数据
        
        Args:
            days: 保留天数，默认使用配置中的值
        """
        days = days or self.retention_days
        
        from datetime import timedelta
        cutoff_time = datetime.now() - timedelta(days=days)
        cutoff_str = cutoff_time.isoformat()
        
        with self.db_lock:
            with self._get_db_connection() as conn:
                cursor = conn.cursor()
                
                # 删除过期告警记录及其截图
                cursor.execute('''
                    SELECT screenshot_path FROM alerts 
                    WHERE timestamp < ?
                ''', (cutoff_str,))
                
                for row in cursor.fetchall():
                    screenshot_path = row['screenshot_path']
                    if screenshot_path and os.path.exists(screenshot_path):
                        try:
                            os.remove(screenshot_path)
                        except:
                            pass
                
                # 删除过期告警记录
                cursor.execute('DELETE FROM alerts WHERE timestamp < ?', (cutoff_str,))
                
                # 删除过期日志
                cursor.execute('DELETE FROM system_logs WHERE timestamp < ?', (cutoff_str,))
                
                conn.commit()
                
                self.log_event(
                    log_level='INFO',
                    module='StorageService',
                    message=f'已清理 {days} 天前的过期数据'
                )
