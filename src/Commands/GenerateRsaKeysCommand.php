<?php

namespace RedJasmine\JwtAuth\Commands;

use Illuminate\Console\Command;
use Illuminate\Support\Str;

class GenerateRsaKeysCommand extends Command
{
    /**
     * 命令签名
     *
     * @var string
     */
    public $signature = 'jwt:keys 
                        {--size=2048 : 密钥长度（位）}
                        {--show : 仅显示密钥，不写入文件}';

    /**
     * 命令描述
     *
     * @var string
     */
    public $description = '生成 RSA 密钥对并保存到 .env 文件';

    /**
     * 执行命令
     *
     * @return int
     */
    public function handle(): int
    {
        $keySize = (int) $this->option('size');

        // 验证密钥长度
        if (!in_array($keySize, [512, 1024, 2048, 4096])) {
            $this->error('密钥长度必须是 512、1024、2048 或 4096 位');

            return self::FAILURE;
        }

        $this->info('=== RSA 密钥对生成工具 ===');
        $this->line("密钥长度: {$keySize} 位");

        // 生成密钥对
        $this->info('正在生成密钥对...');

        try {
            // 获取 OpenSSL 配置，避免生成 .rnd 文件
            $opensslConfig = $this->getOpenSslConfig();
            
            // 设置 OpenSSL 配置，避免生成 .rnd 文件
            $config = [
                'private_key_bits' => $keySize,
                'private_key_type' => OPENSSL_KEYTYPE_RSA,
                'config' => $opensslConfig,
            ];

            $resource = openssl_pkey_new($config);
            if ($resource === false) {
                $this->error('生成密钥对失败: ' . openssl_error_string());

                return self::FAILURE;
            }

            // 导出私钥（也使用配置避免生成 .rnd 文件）
            $privateKey = '';
            if (!openssl_pkey_export($resource, $privateKey, null, ['config' => $opensslConfig])) {
                $this->error('导出私钥失败: ' . openssl_error_string());

                return self::FAILURE;
            }

            // 获取公钥
            $publicKeyDetails = openssl_pkey_get_details($resource);
            if ($publicKeyDetails === false) {
                $this->error('获取公钥失败: ' . openssl_error_string());

                return self::FAILURE;
            }
            $publicKey = $publicKeyDetails['key'];

            // 转换为单行格式（用于 .env）
            // 移除所有换行符和 BEGIN/END 标记，只保留密钥内容
            $privateKeySingleLine = $this->extractKeyContent($privateKey);
            $publicKeySingleLine = $this->extractKeyContent($publicKey);

            // 如果只是显示，不写入文件
            if ($this->option('show')) {
                $this->newLine();
                $this->info('=== RSA 密钥对 ===');
                $this->newLine();
                $this->line('JWT_PRIVATE_KEY="' . $privateKeySingleLine . '"', 'cyan');
                $this->newLine();
                $this->line('JWT_PUBLIC_KEY="' . $publicKeySingleLine . '"', 'cyan');
                
                return self::SUCCESS;
            }

            // 写入 .env 文件（使用引号包裹，确保正确解析）
            $this->writeToEnvFile($privateKeySingleLine, $publicKeySingleLine);

            $this->newLine();
            $this->warn('=== 安全提示 ===');
            $this->line('1. 不要将 .env 文件提交到版本控制');
            $this->line('2. 生产环境请使用安全的密钥管理方案');

            $this->newLine();
            $this->info('完成！');

            return self::SUCCESS;
        } catch (\Exception $e) {
            $this->error('生成密钥对时发生错误: ' . $e->getMessage());

            return self::FAILURE;
        }
    }

    /**
     * 将密钥写入 .env 文件
     *
     * @param string $privateKey
     * @param string $publicKey
     * @return void
     */
    protected function writeToEnvFile(string $privateKey, string $publicKey): void
    {
        $envPath = $this->envPath();

        // 如果 .env 文件不存在，仅显示密钥
        if (!file_exists($envPath)) {
            $this->newLine();
            $this->warn('.env 文件不存在，请手动添加以下内容：');
            $this->newLine();
            // 使用引号包裹，确保特殊字符被正确解析
            $this->line('JWT_PRIVATE_KEY="' . $privateKey . '"', 'cyan');
            $this->newLine();
            $this->line('JWT_PUBLIC_KEY="' . $publicKey . '"', 'cyan');

            return;
        }

        $envContent = file_get_contents($envPath);
        $hasPrivateKey = Str::contains($envContent, 'JWT_PRIVATE_KEY');
        $hasPublicKey = Str::contains($envContent, 'JWT_PUBLIC_KEY');

        // 如果已存在公钥或私钥，都不添加
        if ($hasPrivateKey || $hasPublicKey) {
            $this->newLine();
            $this->comment('密钥已存在于 .env 文件中，跳过添加...');
            if ($hasPrivateKey) {
                $this->line('  - JWT_PRIVATE_KEY 已存在', 'yellow');
            }
            if ($hasPublicKey) {
                $this->line('  - JWT_PUBLIC_KEY 已存在', 'yellow');
            }

            return;
        }

        // 两个都不存在，在文件末尾添加
        // 使用双引号包裹密钥值，确保 .env 文件正确解析
        // 转义双引号，防止密钥内容中的引号破坏格式
        $escapedPrivateKey = str_replace('"', '\\"', $privateKey);
        $escapedPublicKey = str_replace('"', '\\"', $publicKey);
        
        $envContent .= PHP_EOL . 'JWT_PRIVATE_KEY="' . $escapedPrivateKey . '"' . PHP_EOL;
        $envContent .= 'JWT_PUBLIC_KEY="' . $escapedPublicKey . '"' . PHP_EOL;

        file_put_contents($envPath, $envContent);

        $this->newLine();
        $this->info('密钥已成功写入 .env 文件');
    }

    /**
     * 获取 OpenSSL 配置，避免生成 .rnd 文件
     *
     * @return string|null OpenSSL 配置文件路径
     */
    protected function getOpenSslConfig(): ?string
    {
        // 创建临时配置文件
        $configFile = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'openssl_' . uniqid() . '.cnf';
        
        // 创建最小化的 OpenSSL 配置文件
        // 设置 RANDFILE 为空，避免生成 .rnd 文件
        $configContent = <<<'CONFIG'
# OpenSSL 配置文件 - 用于生成 RSA 密钥对
# 禁用 RANDFILE，避免生成 .rnd 文件
RANDFILE = 

[req]
distinguished_name = req_distinguished_name

[req_distinguished_name]
CONFIG;
        
        // 写入临时配置文件
        file_put_contents($configFile, $configContent);
        
        // 注册清理函数，在命令执行完成后删除临时文件
        register_shutdown_function(function () use ($configFile) {
            if (file_exists($configFile)) {
                @unlink($configFile);
            }
        });
        
        return $configFile;
    }

    /**
     * 提取密钥内容（移除 BEGIN/END 标记和换行符）
     *
     * @param string $key 完整的 PEM 格式密钥
     * @return string 只包含密钥内容的单行字符串
     */
    protected function extractKeyContent(string $key): string
    {
        // 移除所有换行符
        $key = str_replace(["\r\n", "\n", "\r"], '', $key);
        
        // 移除 BEGIN/END 标记（支持 PRIVATE KEY 和 PUBLIC KEY）
        $key = preg_replace('/-----BEGIN\s+(PRIVATE|PUBLIC)\s+KEY-----\s*/i', '', $key);
        $key = preg_replace('/\s*-----END\s+(PRIVATE|PUBLIC)\s+KEY-----/i', '', $key);
        
        // 移除所有剩余的空白字符
        $key = trim($key);
        
        return $key;
    }

    /**
     * 获取 .env 文件路径
     *
     * @return string
     */
    protected function envPath(): string
    {
        $app = $this->laravel;
        
        // Laravel 5.4.17+ 使用 basePath 方法
        if (method_exists($app, 'basePath')) {
            return $app->basePath('.env');
        }

        // Laravel < 5.4.17 使用 basePath 属性
        return $app->basePath . DIRECTORY_SEPARATOR . '.env';
    }
}
