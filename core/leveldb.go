package core

import (
	"sync"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/errors"
)

var dbPath = "/var/lib/trojan-manager"

// dbMu 保护 globalDB 的初始化，确保单例安全
var dbMu sync.RWMutex
var globalDB *leveldb.DB

// getDB 获取全局单例数据库连接。
// 程序生命周期内只打开一次 LevelDB，并发读写复用该句柄，
// 避免频繁 Open/Close 导致碎片堆积、Compaction 停滞和文件锁超时。
func getDB() (*leveldb.DB, error) {
	// 快路径：已初始化，直接返回
	dbMu.RLock()
	if globalDB != nil {
		defer dbMu.RUnlock()
		return globalDB, nil
	}
	dbMu.RUnlock()

	// 慢路径：首次初始化
	dbMu.Lock()
	defer dbMu.Unlock()

	// 双重检查，防止并发初始化
	if globalDB != nil {
		return globalDB, nil
	}

	db, err := leveldb.OpenFile(dbPath, nil)
	if err != nil {
		// 尝试自动修复损坏的数据库
		db, err = leveldb.RecoverFile(dbPath, nil)
		if err != nil {
			return nil, err
		}
	}
	globalDB = db
	return globalDB, nil
}

// CloseDB 优雅关闭全局数据库连接（程序退出时调用）
func CloseDB() {
	dbMu.Lock()
	defer dbMu.Unlock()
	if globalDB != nil {
		globalDB.Close()
		globalDB = nil
	}
}

// GetValue 获取 leveldb 值
func GetValue(key string) (string, error) {
	db, err := getDB()
	if err != nil {
		return "", err
	}
	result, err := db.Get([]byte(key), nil)
	if err != nil {
		if err == errors.ErrNotFound {
			return "", err
		}
		return "", err
	}
	return string(result), nil
}

// SetValue 设置 leveldb 值
func SetValue(key string, value string) error {
	db, err := getDB()
	if err != nil {
		return err
	}
	return db.Put([]byte(key), []byte(value), nil)
}

// DelValue 删除 leveldb 值
func DelValue(key string) error {
	db, err := getDB()
	if err != nil {
		return err
	}
	return db.Delete([]byte(key), nil)
}
