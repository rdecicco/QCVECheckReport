#ifndef QSQLTABLEVIEW_H
#define QSQLTABLEVIEW_H

#include "qsqlquerymodel.h"
#include "qstandarditemmodel.h"
#include <QTableView>

enum PackagesColumnIndex {
    ID,
    Name,
    Layer,
    Version,
    CVEReportID,
    Critical,
    High,
    Medium,
    Low,
    None,
    Unpatched,
    Patched,
    Ignored,
    PackagesColumnsCount
};

enum CVEsColumnIndex {
    PackageID,
    PackageName,
    PackageLayer,
    PackageVersion,
    IssueID,
    IssueStatus,
    IssueCVEID,
    CVECVSS4Score,
    CVECVSS3Score,
    CVECVSS2Score,
    CVEVector,
    CVEVectorString,
    CVESummary,
    CVEsColumnsCount
};

enum NVDsColumnIndex {
    NVDID,
    Summary,
    ScoreV2,
    ScoreV3,
    ScoreV4,
    Modified,
    Vector,
    VectorString,
    NVDsColumnCount
};

enum ProductsColumnIndex {
    ProductID,
    Vendor,
    Product,
    VersionStart,
    OperatorStart,
    VersionEnd,
    OperatorEnd,
    ProductsColumnCount
};

class QSqlTableView : public QTableView
{
public:
    explicit QSqlTableView(QSqlQueryModel *model, QWidget *parent = nullptr);
    ~QSqlTableView() override;

    QStandardItemModel* getModel();
    void setSqlQueryModel(QSqlQueryModel* sqlQueryModel);
    QSqlQueryModel* getSqlQueryModel();

    bool viewportEvent(QEvent *event) override;

protected:
    QSqlQueryModel* sqlModel;
    QStandardItemModel* model;

public  slots:
    void updateStandardItemModel(const QModelIndex &topLeft, const QModelIndex &bottomRight, const QList<int> &roles = QList<int>());

};

class QPackagesTableView: public QSqlTableView
{
public:
    explicit QPackagesTableView(QSqlQueryModel *model, QWidget *parent = nullptr);
    ~QPackagesTableView() override;

     bool viewportEvent(QEvent *event) override;
};

class QCVEsTableView: public QSqlTableView
{
public:
    explicit QCVEsTableView(QSqlQueryModel *model, QWidget *parent = nullptr);
    ~QCVEsTableView() override;

    bool viewportEvent(QEvent *event) override;
};

class QNVDsTableView: public QSqlTableView
{
public:
    explicit QNVDsTableView(QSqlQueryModel *model, QWidget *parent = nullptr);
    ~QNVDsTableView() override;

    bool viewportEvent(QEvent *event) override;
};

class QProductsTableView: public QSqlTableView
{
public:
    explicit QProductsTableView(QSqlQueryModel *model, QWidget *parent = nullptr);
    ~QProductsTableView() override;

    bool viewportEvent(QEvent *event) override;
};

#endif // QSQLTABLEVIEW_H
